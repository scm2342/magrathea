package agent

// The debug grant (release 0.40, plan 47 §6.1, ADR-0077). The user accepts the debug grant of the network on this
// device (the polkit action grant: the own password); the agent signs the acceptance with the device key and keeps the
// grant (the hash and the limits) in agent.json. Then an owner or an admin can start a debug session on this device
// without the user. The agent answers in such a session only in the limits of its own copy of the grant: the time from
// the first sight of the session, the scopes, MCP, the pause after the user ended a session, and the end of the
// grant. A node can not make the grant larger (ADR-0014).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/adminsess"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/sign"
)

// DebugGrant is the debug grant that this device accepted (in agent.json).
type DebugGrant struct {
	DocumentID   string   `json:"document_id"`
	Version      uint32   `json:"version"`
	Hash         []byte   `json:"hash"`
	Title        string   `json:"title"`
	MaxSessionMs int64    `json:"max_session_ms"`
	Scopes       []string `json:"scopes"`
	MCP          bool     `json:"mcp,omitempty"`
	PauseMs      int64    `json:"pause_ms"`
	AcceptedMs   int64    `json:"accepted_ms"`       // the local clock
	EndMs        int64    `json:"end_ms,omitempty"`  // the end of the acceptance in the local clock (0: none)
	UserID       string   `json:"user_id,omitempty"` // the user of the device (the accepter of the signed records)
	// Generator is the generator version of the text of the limits that the user accepted (S-467, SR-2026-12-22).
	// 0: a grant accepted on release 0.51 or earlier, the text of the version 1.
	Generator uint32 `json:"generator,omitempty"`
	// The limits of the version 3 (plan 65 §5): a session of an admin without an end (until the end of the grant),
	// no end of such a session by the user (only the withdrawal). EndMs is then the end of the hashed limits.
	NoSessionEnd bool `json:"no_session_end,omitempty"`
	NoUserEnd    bool `json:"no_user_end,omitempty"`
}

// adminSession is the session of an admin in the state, from the last long-poll.
type adminSession struct {
	untilMs int64 // the end in the state (the clock of the node)
	scopes  []string
	mcp     bool
	admin   string // the login of the admin
	startMs int64  // the start in the state: the identity of the session
	// stmt is the checked statement of the voters about the session (plan 65 §5, question 561; nil: none). A grant of
	// the generator version 3 needs it.
	stmt *signv1.AdminSessionStatement
}

// limits returns the limits of the grant as a message.
func (g *DebugGrant) limits() *signv1.DebugGrant {
	l := &signv1.DebugGrant{MaxSessionMs: g.MaxSessionMs, Scopes: g.Scopes, Mcp: g.MCP, PauseMs: g.PauseMs,
		NoSessionEnd: g.NoSessionEnd, NoUserEnd: g.NoUserEnd}
	if g.Generator >= 3 {
		l.EndMs = g.EndMs
	}
	return l
}

// adminUntil is the local end of the session of an admin that the agent answers at now (0: none): the session must be
// the one of the last long-poll, not ended by the user, after the pause, in the time of the grant from its first
// sight, and the grant must not have ended.
func adminUntil(st DebugState, s adminSession, now int64) int64 {
	g := st.Grant
	switch {
	case g == nil, s.startMs == 0, s.startMs != st.AdminMs, st.AdminMs == st.AdminEndedMs:
		return 0
	case g.EndMs > 0 && now >= g.EndMs, !g.NoUserEnd && now < st.PauseUntilMs: // plan 65 §5: the pause only with the end by the user
		return 0
	}
	until := int64(consent.SessionNoEnd) // plan 65 §5: until the end of the grant
	if !g.NoSessionEnd {
		until = st.AdminSeenMs + g.MaxSessionMs
	}
	if g.EndMs > 0 {
		until = min(until, g.EndMs)
	}
	if g.Generator >= 3 { // question 561: a statement of the voters of at most adminsess.MaxAge, for this session
		if s.stmt == nil || s.stmt.GetStartMs() != s.startMs || now-s.stmt.GetTimeMs() > adminsess.MaxAge.Milliseconds() {
			return 0
		}
		until = min(until, s.stmt.GetUntilMs())
	}
	if now >= until {
		return 0
	}
	return until
}

// grantConsent checks a query in the session of an admin against the grant (the scopes of the grant and of the
// session, MCP only when both permit it).
func grantConsent(st DebugState, s adminSession, now int64, q *apiv1.DebugQueryInfo) (bool, error) {
	if adminUntil(st, s, now) == 0 {
		return false, nil
	}
	if !slices.Contains(st.Grant.Scopes, q.GetScope()) || !slices.Contains(s.scopes, q.GetScope()) {
		return true, fmt.Errorf("the debug grant of this device does not give the scope %s", q.GetScope())
	}
	if q.GetOrigin() != "" && (!st.Grant.MCP || !s.mcp) {
		return true, errors.New("the debug grant of this device does not permit the queries of MCP sessions")
	}
	return true, nil
}

// noteAdminSession records the first sight of a new session of an admin (its start in the state), so that its time
// counts from then also after a restart of the agent. It reports whether the session is new.
func (a *Agent) noteAdminSession(s adminSession) bool {
	a.mu.Lock()
	st := &a.state.Debug
	if st.Grant == nil || s.startMs == 0 || s.startMs == st.AdminMs {
		a.mu.Unlock()
		return false
	}
	now := a.opt.Now().UnixMilli()
	if st.Grant.Generator >= 3 {
		// Question 561: the voters signed the session; never an older start than the last session (no replay).
		if s.stmt == nil || s.stmt.GetStartMs() != s.startMs || s.startMs < st.AdminMs {
			a.mu.Unlock()
			return false
		}
	} else if st.AdminSeenMs > 0 && now < st.AdminSeenMs+st.Grant.MaxSessionMs+st.Grant.PauseMs {
		// S-192: the agent has no proof of a session of an admin under an older grant (one node can give new start
		// values). A new session counts only after the longest session plus the pause from the first sight of the
		// last one; else the longest session of the grant would be no bound.
		a.mu.Unlock()
		return false
	}
	st.AdminMs, st.AdminSeenMs = s.startMs, now
	a.mu.Unlock()
	if err := a.saveState(); err != nil {
		a.log.Warn("debug: save the start of the session of an admin", "error", err)
	}
	return true
}

// checkAdminStatement checks the statement of the voters about the session of an admin (question 561): valid for the
// manifest m and the device at now (local clock, as S-168), for the session with the start startMs and the version of
// the grant g that the device accepted.
func checkAdminStatement(signed *signv1.Signed, fp []byte, m *signv1.Manifest, deviceID string, g *DebugGrant,
	startMs int64, now time.Time) (*signv1.AdminSessionStatement, error) {
	st, err := adminsess.Verify(signed, fp, m, deviceID, now)
	if err != nil {
		return nil, err
	}
	if st.GetStartMs() != startMs || g == nil || !bytes.Equal(st.GetGrantHash(), g.Hash) {
		return nil, errors.New("the statement of the voters is for another session or another version of the grant")
	}
	return st, nil
}

// endAdminByUser ends the session of an admin for debug off of the user, unless the grant has no end by the user
// (plan 65 §5: then only the withdrawal ends it). It reports whether a session of an admin ended.
func (a *Agent) endAdminByUser() bool {
	now := a.opt.Now().UnixMilli()
	a.debug.mu.Lock()
	s := a.debug.admin
	a.debug.mu.Unlock()
	a.mu.RLock()
	st := a.state.Debug
	a.mu.RUnlock()
	if adminUntil(st, s, now) == 0 || st.Grant.NoUserEnd {
		return false
	}
	a.endAdminLocally()
	return true
}

// endAdminLocally ends the session of an admin on this device (the user ended it, or the grant ended): the agent
// answers no more query in it, and no new session for the pause of the grant. Before the report to the node (S-27).
func (a *Agent) endAdminLocally() {
	now := a.opt.Now().UnixMilli()
	a.debug.mu.Lock()
	s := a.debug.admin
	a.debug.mu.Unlock()
	a.mu.Lock()
	endAdminLocked(&a.state.Debug, s, now)
	a.mu.Unlock()
}

// endAdminLocked is endAdminLocally with a.mu held.
func endAdminLocked(st *DebugState, s adminSession, now int64) {
	if adminUntil(*st, s, now) > 0 {
		st.AdminEndedMs = st.AdminMs
		st.PauseUntilMs = now + st.Grant.PauseMs
	}
}

// fetchGrants gets the debug grants of this device from a node and checks each one: the hash of the version over
// the network of the manifest, and the text of the limits in the text (the user reads the limits that the agent
// enforces).
func (a *Agent) fetchGrants(ctx context.Context) ([]*apiv1.DeviceGrant, string, error) {
	var resp *apiv1.ListGrantsResponse
	c := a.newClient()
	if err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		r, err := s.ListGrants(ctx, connect.NewRequest(&apiv1.ListGrantsRequest{}))
		if err == nil {
			resp = r.Msg
		}
		return err
	}); err != nil {
		return nil, "", err
	}
	a.setReportReads(resp.GetReportReads())
	netID := a.chain.Current().GetNetworkId()
	defer func() { a.syncGrant(resp.GetGrants()) }()
	for _, g := range resp.GetGrants() {
		d := g.GetDocument()
		if slices.Contains(consent.DeviceGrantTypes, d.GetType()) { // plan 47 §6.2, §6.3: the version of this device
			if len(d.GetHash()) == 0 {
				continue // no roles or locks now: only the withdrawal of an acceptance
			}
			a.mu.RLock()
			deviceID := a.state.DeviceID
			a.mu.RUnlock()
			if !bytes.Equal(consent.DocumentHash(netID, d), d.GetHash()) {
				return nil, "", fmt.Errorf("the server node gave a grant %s that does not match its hash", d.GetId())
			}
			if err := consent.CheckDeviceGrant(d, deviceID); err != nil {
				return nil, "", err
			}
			continue
		}
		if d.GetType() == consent.TypeReporting { // plan 65 §3.4
			if err := checkReportingDocument(netID, d); err != nil {
				return nil, "", err
			}
			continue
		}
		if d.GetType() != consent.TypeDebugGrant || d.GetKind() != consent.KindGrant ||
			!bytes.Equal(consent.DocumentHash(netID, d), d.GetHash()) {
			return nil, "", fmt.Errorf("the server node gave a grant %s that does not match its hash", d.GetId())
		}
		if err := consent.CheckGrantText(d); err != nil {
			return nil, "", err
		}
		if _, err := consent.NormalizeDebugGrant(d.GetDebugGrant()); err != nil {
			return nil, "", fmt.Errorf("the grant %s: %v", d.GetId(), err)
		}
	}
	a.syncReporting(ctx, resp.GetGrants(), resp.GetUserId())
	return resp.GetGrants(), resp.GetUserId(), nil
}

// syncGrant drops the local copy of the grant when the list of a node does not have its version as accepted: a new
// version, a retirement or a lost target (S-191). The list can not make the grant larger: it only ends it.
func (a *Agent) syncGrant(list []*apiv1.DeviceGrant) {
	a.mu.Lock()
	g := a.state.Debug.Grant
	if g == nil || slices.ContainsFunc(list, func(d *apiv1.DeviceGrant) bool {
		return d.GetDocument().GetId() == g.DocumentID && bytes.Equal(d.GetDocument().GetHash(), g.Hash) && d.GetAcceptedMs() > 0
	}) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	a.endAdminLocally()
	a.mu.Lock()
	a.state.Debug.Grant = nil
	a.mu.Unlock()
	a.log.Info("debug: the grant of this device ended (a new version, a retirement or another target)", "document",
		g.DocumentID)
	if err := a.saveState(); err != nil {
		a.log.Warn("debug: save the end of the grant", "error", err)
	}
}

// ListGrants returns the debug grants of this device with their texts (checked), and the acceptance of this agent.
func (a *Agent) ListGrants(ctx context.Context) ([]*localv1.LocalGrant, error) {
	gs, _, err := a.fetchGrants(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.RLock()
	own, rep := a.state.Debug.Grant, a.state.Reporting
	a.mu.RUnlock()
	var out []*localv1.LocalGrant
	a.mu.RLock()
	copies := map[string]*DeviceGrantCopy{}
	for _, c := range []*DeviceGrantCopy{a.state.Carrier, a.state.Locked} {
		if c != nil {
			copies[c.DocumentID] = c
		}
	}
	a.mu.RUnlock()
	for _, g := range gs {
		d := g.GetDocument()
		lg := &localv1.LocalGrant{DocumentId: d.GetId(), Version: d.GetVersion(), Hash: d.GetHash(), Title: d.GetTitle(),
			Text: d.GetText(), Limits: d.GetDebugGrant(), Type: d.GetType(), Carrier: d.GetCarrier(),
			LockedSettings: d.GetLockedSettings(), Reporting: d.GetReporting()}
		if lg.Type == "" {
			lg.Type = consent.TypeDebugGrant
		}
		if own != nil && own.DocumentID == d.GetId() && bytes.Equal(own.Hash, d.GetHash()) {
			lg.AcceptedMs, lg.EndMs = own.AcceptedMs, own.EndMs
		}
		if c := copies[d.GetId()]; c != nil && bytes.Equal(c.Hash, d.GetHash()) {
			lg.AcceptedMs = c.AcceptedMs
		}
		if rep != nil && rep.DocumentID == d.GetId() && bytes.Equal(rep.Hash, d.GetHash()) {
			lg.AcceptedMs, lg.NarrowedMs = rep.AcceptedMs, rep.NarrowedMs
			if rep.Service {
				lg.ConsentClasses = rep.Classes
			}
			if e := d.GetReporting().GetEndMs(); e != 0 {
				lg.EndMs = e
			}
		}
		out = append(out, lg)
	}
	return out, nil
}

// SetGrant accepts the version of the debug grant with the hash (the version that the user read), or withdraws the
// grant of this device (an empty document: the grant of this device). The withdrawal is local first and needs no
// node (S-190): the agent answers no query of an admin from then on; the report to a node follows.
func (a *Agent) SetGrant(ctx context.Context, m *localv1.SetGrantRequest) error {
	if !m.GetAccept() {
		if done, err := a.withdrawDeviceGrant(ctx, m.GetDocumentId()); done || err != nil { // plan 47 §6.2, §6.3
			return err
		}
		if done, err := a.withdrawReporting(ctx, m.GetDocumentId()); done || err != nil { // plan 65 §3.4
			return err
		}
		return a.withdrawGrant(ctx, m.GetDocumentId())
	}
	gs, userID, err := a.fetchGrants(ctx)
	if err != nil {
		return err
	}
	var doc *apiv1.Document
	for _, g := range gs {
		if g.GetDocument().GetId() == m.GetDocumentId() {
			doc = g.GetDocument()
		}
	}
	// The node names the user of the device (state.UserDevice comes only with a renewal); the state machine checks it.
	if userID == "" {
		if doc != nil && doc.GetType() == consent.TypeReporting { // plan 65 §3.5: the local consent of the host
			if c, ok := ctx.Value(callerKey{}).(caller); !ok || !a.privileged(c.localUser) {
				return errors.New("the reports of a service device need the local consent of root " +
					"(sudo magrathea reports service on)")
			}
			return a.acceptServiceReporting(doc, m.GetHash(), m.GetClasses(), false)
		}
		return errors.New("a debug grant is for a device of a user; a service device uses magrathea debug service on")
	}
	if len(m.GetClasses()) > 0 {
		return errors.New("the classes are for the local consent of a service device")
	}
	if doc == nil {
		return fmt.Errorf("no debug grant %s for this device", m.GetDocumentId())
	}
	if slices.Contains(consent.DeviceGrantTypes, doc.GetType()) { // plan 47 §6.2, §6.3
		if len(doc.GetHash()) == 0 {
			return fmt.Errorf("this device has no version of the grant %s (no roles or locks)", doc.GetId())
		}
		return a.acceptDeviceGrant(ctx, doc, m.GetHash(), userID)
	}
	if doc.GetType() == consent.TypeReporting { // plan 65 §3.4
		return a.acceptReporting(ctx, doc, m.GetHash(), userID, false)
	}
	if !bytes.Equal(doc.GetHash(), m.GetHash()) {
		return errors.New("the debug grant has a new version: read it again (magrathea debug grant show)")
	}
	now := a.opt.Now().UnixMilli()
	l := doc.GetDebugGrant()
	// S-191: before the version 3, the end comes from the node (not in the hash): at most the longest end of a grant.
	// R-03 (plan 65 §5): from the version 3, only the hashed end (0: no end); the acceptance has no end of its own.
	valid, end := doc.GetAcceptValidMs(), l.GetEndMs()
	if doc.GetGenerator() >= 3 {
		valid = 0
	} else {
		if valid <= 0 || valid > consent.MaxGrantValid.Milliseconds() {
			valid = consent.MaxGrantValid.Milliseconds()
		}
		end = now + valid
		valid = doc.GetAcceptValidMs()
	}
	if _, err := a.recordGrant(ctx, doc.GetId(), doc.GetHash(), userID, "accept", valid); err != nil {
		return err
	}
	a.mu.Lock()
	a.state.Debug.Grant = &DebugGrant{DocumentID: doc.GetId(), Version: doc.GetVersion(), Hash: doc.GetHash(),
		Title: doc.GetTitle(), MaxSessionMs: l.GetMaxSessionMs(), Scopes: l.GetScopes(), MCP: l.GetMcp(),
		PauseMs: l.GetPauseMs(), AcceptedMs: now, EndMs: end, UserID: userID, Generator: doc.GetGenerator(),
		NoSessionEnd: l.GetNoSessionEnd(), NoUserEnd: l.GetNoUserEnd()}
	a.mu.Unlock()
	a.log.Info("debug: the grant is accepted on this device", "document", doc.GetId(), "version", doc.GetVersion())
	return a.saveState()
}

// withdrawGrant withdraws the grant of this device: first locally (one lock: two withdrawals at the same time drop it
// once, S-198), then the report to a node.
func (a *Agent) withdrawGrant(ctx context.Context, id string) error {
	now := a.opt.Now().UnixMilli()
	a.debug.mu.Lock()
	admin := a.debug.admin
	a.debug.mu.Unlock()
	a.mu.Lock()
	g := a.state.Debug.Grant
	if g == nil || (id != "" && g.DocumentID != id) {
		a.mu.Unlock()
		return fmt.Errorf("this device did not accept the debug grant %s", id)
	}
	endAdminLocked(&a.state.Debug, admin, now) // S-492: only after the check of the document
	a.state.Debug.Grant = nil
	a.mu.Unlock()
	if err := a.saveState(); err != nil {
		return err
	}
	a.log.Info("debug: the grant is withdrawn on this device", "document", g.DocumentID)
	userID := g.UserID
	if userID == "" { // a grant of an earlier build of 0.40: the node names the user
		if _, u, err := a.fetchGrants(ctx); err == nil {
			userID = u
		}
	}
	if _, err := a.recordGrant(ctx, g.DocumentID, g.Hash, userID, "withdraw", 0); err != nil {
		return fmt.Errorf("the grant is withdrawn on this device (it answers no session of an admin); the report to the "+
			"node failed: %w", err)
	}
	return nil
}

// signedTime is the time of a signed record in the clock of the node, after the last one.
func (a *Agent) signedTime(last int64) int64 {
	return max(a.opt.Now().Add(a.clock.Offset()).UnixMilli(), last+1)
}

// recordGrant signs the acceptance (with the end after validMs; 0: none) or the withdrawal with the device key and
// sends it to a node (RECORD_GRANT). It returns the signed time.
func (a *Agent) recordGrant(ctx context.Context, docID string, hash []byte, userID, action string, validMs int64) (int64, error) {
	a.mu.Lock()
	t := a.signedTime(a.state.Debug.GrantTimeMs)
	a.state.Debug.GrantTimeMs = t
	a.mu.Unlock()
	var end int64
	if action == "accept" && validMs > 0 {
		end = t + validMs
	}
	acc := &signv1.Acceptance{Version: 1, NetworkId: a.chain.Current().GetNetworkId(), DocumentId: docID, Hash: hash,
		UserId: userID, DeviceId: a.state.DeviceID, TimeMs: t, Action: action, Accepter: consent.AccepterDevice, EndMs: end}
	signed, err := sign.SignMessage(sign.PurposeConsent, acc, a.signer())
	if err != nil {
		return 0, err
	}
	err = a.sendGrantRecord(ctx, signed)
	if err != nil && action == "withdraw" {
		// S-226 (SR-2026-12-09b): the withdrawal is local already; its report waits and goes again with the next step.
		a.mu.Lock()
		raw, _ := proto.Marshal(signed)
		a.state.GrantReports = append(a.state.GrantReports, raw)
		a.mu.Unlock()
		if serr := a.saveState(); serr != nil {
			a.log.Warn("grant: save the report that waits", "error", serr)
		}
	}
	return t, err
}

// sendGrantRecord sends a signed acceptance or withdrawal to a node (RECORD_GRANT).
func (a *Agent) sendGrantRecord(ctx context.Context, signed *signv1.Signed) error {
	if a.grantSend != nil {
		return a.grantSend(ctx, signed)
	}
	c := a.newClient()
	return c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.RecordGrant(ctx, connect.NewRequest(&apiv1.RecordGrantRequest{Acceptance: signed}))
		return err
	})
}

// retryGrantReports sends the withdrawals whose report failed (S-226), in their order; it stops at the first error.
// A record that a node refuses (for example, a newer record exists) is dropped: the state machine decided.
func (a *Agent) retryGrantReports(ctx context.Context) {
	for {
		a.mu.RLock()
		if a.state == nil || len(a.state.GrantReports) == 0 {
			a.mu.RUnlock()
			return
		}
		raw := a.state.GrantReports[0]
		a.mu.RUnlock()
		signed := &signv1.Signed{}
		err := proto.Unmarshal(raw, signed)
		if err == nil {
			err = a.sendGrantRecord(ctx, signed)
			if err != nil && (retryable(ctx, err) || ctx.Err() != nil) {
				return // no node (also a timeout of an address), or the agent stops: the next step
			}
			if err != nil {
				a.log.Warn("grant: a node refused a withdrawal that waited; it is dropped", "error", err)
			}
		}
		a.mu.Lock()
		if len(a.state.GrantReports) > 0 {
			a.state.GrantReports = a.state.GrantReports[1:]
		}
		a.mu.Unlock()
		if err := a.saveState(); err != nil {
			a.log.Warn("grant: save the reports", "error", err)
			return
		}
	}
}

func (l *localService) ListGrants(ctx context.Context, _ *connect.Request[localv1.ListGrantsRequest]) (*connect.Response[localv1.ListGrantsResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	gs, err := l.a.ListGrants(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(&localv1.ListGrantsResponse{Grants: gs}), nil
}

func (l *localService) SetGrant(ctx context.Context, req *connect.Request[localv1.SetGrantRequest]) (*connect.Response[localv1.SetGrantResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.grantRight(ctx, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	if err := l.a.SetGrant(ctx, req.Msg); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("debug grant through the agent socket", "caller", p, "document", req.Msg.GetDocumentId(),
		"accept", req.Msg.GetAccept())
	return connect.NewResponse(&localv1.SetGrantResponse{Debug: l.a.DebugStatus()}), nil
}

// grantRight checks that the caller may accept or withdraw the debug grant of this device (S-193): the user who joined
// the host, root and the user of the agent (the call needed the action grant: the own password); another user, also a
// member of the socket group, needs grant-other (the password of an admin).
func (a *Agent) grantRight(ctx context.Context, interactive bool) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if a.privileged(c.localUser) || a.joinedBy(c.localUser) {
		return nil
	}
	return a.authorize(ctx, actionGrantOther, interactive)
}

// EndDebug ends the debug session of this device (the session of the user or of an admin): the safe direction, thus
// the action use (plan 47 §6.1). The pause of the grant starts.
func (l *localService) EndDebug(ctx context.Context, _ *connect.Request[localv1.EndDebugRequest]) (*connect.Response[localv1.EndDebugResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.SetDebug(ctx, &localv1.SetDebugRequest{}); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("debug session ended through the agent socket", "caller", p)
	return connect.NewResponse(&localv1.EndDebugResponse{Debug: l.a.DebugStatus()}), nil
}

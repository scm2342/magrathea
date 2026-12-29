package agent

// The debug mode of the device (release 0.17, plans/29; questions 135, 143, 144, 146). The user turns on a debug
// session; the agent signs it with the device key and reports it. The agent gets the open queries of the debuggers
// in its long-poll and answers them, read-only: never keys, tokens, traffic or remote commands.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/nebulalog"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/encoding/protojson"
)

// The limits of the debug mode (the state machine has the same: internal/fsm).
const (
	debugDefault   = 4 * time.Hour
	debugMax       = 7 * 24 * time.Hour
	debugAnswerMax = 256 << 10
	logRingLines   = 2000
	debugRecent    = 50
)

var debugScopes = []string{"state", "network", "logs", "metrics"}

// DebugState is the debug session that this agent signed last (in agent.json).
type DebugState struct {
	UntilMs   int64    `json:"until_ms,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	MCP       bool     `json:"mcp,omitempty"`
	TimeMs    int64    `json:"time_ms,omitempty"` // the time of the last signed session: each new one is newer
	MCPAlways bool     `json:"mcp_always,omitempty"`
	// Service is the local consent for the sessions that an admin turns on (a service device; S-01, release 0.23.1).
	// Without it, the agent answers only in a session that its user turned on.
	Service bool `json:"service,omitempty"`
	// ServiceScopes and ServiceUntilMs limit the consent for the sessions of an admin (S-37, release 0.31; the local
	// clock; 0: no end). Empty scopes with Service: a consent of an earlier release, all scopes.
	ServiceScopes  []string `json:"service_scopes,omitempty"`
	ServiceUntilMs int64    `json:"service_until_ms,omitempty"`
	// Release 0.40 (plan 47 §6.1): the debug grant that this device accepted (nil: none), the signed time of the last
	// record of a grant (each new one is newer), the session of an admin that the agent answers (its start in the
	// state, and its first sight in the local clock), the start of the last session that the user ended, and the end
	// of the pause after it (local clock).
	Grant        *DebugGrant `json:"grant,omitempty"`
	GrantTimeMs  int64       `json:"grant_time_ms,omitempty"`
	AdminMs      int64       `json:"admin_ms,omitempty"`
	AdminSeenMs  int64       `json:"admin_seen_ms,omitempty"`
	AdminEndedMs int64       `json:"admin_ended_ms,omitempty"`
	PauseUntilMs int64       `json:"pause_until_ms,omitempty"`
}

// debugRun is the state of the debug mode in memory: the open and answered queries, the session in the state.
type debugRun struct {
	mu          sync.Mutex
	known       map[string]bool // the queries that the agent answered or tries
	recent      []*localv1.LocalDebugQuery
	serverUntil int64
	admin       adminSession // the session of an admin in the state (release 0.40)
}

// logRing keeps the newest log lines of the agent for the scope logs.
type logRing struct {
	mu    sync.Mutex
	lines []logLine
	next  int
	// sink gets each line too (the local diagnostic capture, plan 75); nil: none.
	sink atomic.Pointer[func(logLine)]
}

type logLine struct {
	level  slog.Level
	text   string
	nebula bool // a line of Nebula (Android: LogRing.NebulaHandler; S-467)
	// captureOnly: the line goes only into a running capture, not into the ring (S-652: a line of Nebula under the
	// level info, which the Android core gives only during a capture).
	captureOnly bool
}

func (r *logRing) add(l logLine) {
	if s := r.sink.Load(); s != nil {
		(*s)(l)
	}
	if l.captureOnly {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) < logRingLines {
		r.lines = append(r.lines, l)
		return
	}
	r.lines[r.next] = l
	r.next = (r.next + 1) % logRingLines
}

// tail returns the newest lines at level or higher, at most max bytes, the oldest first.
func (r *logRing) tail(level slog.Level, max int) []byte { return r.tailOf(level, max, true) }

// tailOf is tail, without the lines of Nebula when nebula is false.
func (r *logRing) tailOf(level slog.Level, max int, nebula bool) []byte {
	r.mu.Lock()
	ordered := append(slices.Clone(r.lines[r.next:]), r.lines[:r.next]...)
	r.mu.Unlock()
	var out []string
	size := 0
	for i := len(ordered) - 1; i >= 0; i-- {
		l := ordered[i]
		if l.level < level || (l.nebula && !nebula) {
			continue
		}
		if size+len(l.text)+1 > max {
			break
		}
		size += len(l.text) + 1
		out = append(out, l.text)
	}
	slices.Reverse(out)
	if len(out) == 0 {
		return nil
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// LogRing is the ring of the newest log lines for the scope logs. A platform can give its own ring (Options.LogRing):
// then its other parts log into the same ring (Android: the core and Nebula; question 535).
type LogRing struct{ r logRing }

// NewLogRing returns an empty ring.
func NewLogRing() *LogRing { return &LogRing{} }

// Handler returns a handler that writes each record to next and into the ring.
func (r *LogRing) Handler(next slog.Handler) slog.Handler { return newRingHandler(next, &r.r) }

// NebulaHandler is Handler for the log of Nebula: the ring marks its lines, so that the agent can leave them out of an
// answer under a debug grant that does not name them (S-467).
func (r *LogRing) NebulaHandler(next slog.Handler) slog.Handler {
	h := newRingHandler(next, &r.r)
	h.nebula = true
	return h
}

// Text returns the newest lines at level or higher, at most max bytes, the oldest first.
func (r *LogRing) Text(level slog.Level, max int) string { return string(r.r.tail(level, max)) }

// logsAnswer is the answer of the scope logs: the lines of the agent, then the lines of magrathea nebula from its
// runtime folder (question 535; nebulalog), each part at most half of the answer when both are there. Without nebula
// (a session under a grant of the generator version 1, S-467): only the lines of the agent.
func (a *Agent) logsAnswer(level slog.Level, nebula bool) []byte {
	if !nebula {
		return a.logs.tailOf(level, debugAnswerMax, false)
	}
	path := filepath.Join(a.opt.NebulaRunDir, nebulalog.FileName)
	if _, err := os.Stat(path); err != nil {
		return a.logs.tail(level, debugAnswerMax)
	}
	own := a.logs.tail(level, debugAnswerMax/2)
	neb, at, err := nebulalog.Tail(path, level, debugAnswerMax-len(own)-128)
	if err != nil {
		return own
	}
	head := fmt.Sprintf("# The log of magrathea nebula (written at %s)\n", at.UTC().Format(time.RFC3339))
	return append(append(own, head...), neb...)
}

// ringHandler writes each record to the next handler and, as text, to the ring.
type ringHandler struct {
	next slog.Handler
	ring *logRing
	text slog.Handler // formats into buf
	buf  *bytes.Buffer
	mu   *sync.Mutex
	// nebula marks the lines as lines of Nebula (LogRing.NebulaHandler).
	nebula bool
}

func newRingHandler(next slog.Handler, ring *logRing) *ringHandler {
	buf := &bytes.Buffer{}
	return &ringHandler{next: next, ring: ring, buf: buf, mu: &sync.Mutex{},
		text: slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})}
}

func (h *ringHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelDebug || h.next.Enabled(ctx, l)
}

func (h *ringHandler) Handle(ctx context.Context, r slog.Record) error {
	h.mu.Lock()
	h.buf.Reset()
	_ = h.text.Handle(ctx, r)
	line := strings.TrimRight(h.buf.String(), "\n")
	h.mu.Unlock()
	h.ring.add(logLine{level: r.Level, text: line, nebula: h.nebula, captureOnly: h.nebula && r.Level < slog.LevelInfo})
	if h.next.Enabled(ctx, r.Level) {
		return h.next.Handle(ctx, r)
	}
	return nil
}

func (h *ringHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &ringHandler{next: h.next.WithAttrs(as), ring: h.ring, text: h.text.WithAttrs(as), buf: h.buf, mu: h.mu,
		nebula: h.nebula}
}

func (h *ringHandler) WithGroup(name string) slog.Handler {
	return &ringHandler{next: h.next.WithGroup(name), ring: h.ring, text: h.text.WithGroup(name), buf: h.buf, mu: h.mu,
		nebula: h.nebula}
}

// debugTimes gives the times of a debug session of the duration d (0: off): the time and the end of the signed
// session in the clock of the node (local time plus its offset, after the last signed time), and the local end of the
// consent in the local clock (S-28: the offset comes from the Date header of a node, without a bound).
func debugTimes(local time.Time, offset time.Duration, last int64, d time.Duration) (signed, signedUntil, localUntil int64) {
	signed = max(local.Add(offset).UnixMilli(), last+1)
	if d > 0 {
		signedUntil, localUntil = signed+d.Milliseconds(), local.UnixMilli()+d.Milliseconds()
	}
	return signed, signedUntil, localUntil
}

// serviceConsent checks `debug service on` (S-37, SR-2026-12-02): not on a device of a user (its user turns on a
// session); the scopes (default state; "all": all) and the end (the local clock; 0: no end: the admin of the device
// decides).
func (a *Agent) serviceConsent(m *localv1.SetDebugRequest) ([]string, int64, error) {
	a.mu.RLock()
	user := a.state.UserDevice
	a.mu.RUnlock()
	if user {
		return nil, 0, errors.New("this is a device of a user: the user turns on a debug session (magrathea debug on); " +
			"service on is for a service device")
	}
	scopes := m.GetScopes()
	switch {
	case len(scopes) == 0:
		scopes = []string{"state"}
	case len(scopes) == 1 && scopes[0] == "all":
		scopes = slices.Clone(debugScopes)
	}
	for _, sc := range scopes {
		if !slices.Contains(debugScopes, sc) {
			return nil, 0, fmt.Errorf("scope %q (%s, or all)", sc, strings.Join(debugScopes, ", "))
		}
	}
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if m.GetForMs() < 0 {
		return nil, 0, errors.New("a negative duration")
	}
	var until int64
	if m.GetForMs() > 0 {
		until = a.opt.Now().UnixMilli() + m.GetForMs()
	}
	return scopes, until, nil
}

// SetDebug turns the debug session of this device on (for a duration, with the scopes) or off, and reports it.
// With mcp_always and not on, it changes only the permanent consent for MCP.
func (a *Agent) SetDebug(ctx context.Context, m *localv1.SetDebugRequest) error {
	a.mu.RLock()
	st := a.state.Debug
	a.mu.RUnlock()
	switch m.GetService() {
	case "":
	case "on", "off":
		if m.GetOn() || m.GetMcpAlways() != "" {
			return errors.New("service on|off is a separate change")
		}
		on := m.GetService() == "on"
		var scopes []string
		var until int64
		if on {
			var err error
			if scopes, until, err = a.serviceConsent(m); err != nil {
				return err
			}
		}
		a.mu.Lock()
		a.state.Debug.Service, a.state.Debug.ServiceScopes, a.state.Debug.ServiceUntilMs = on, scopes, until
		a.mu.Unlock()
		a.log.Info("debug: the local consent for the sessions of an admin (a service device)", "on", on, "scopes", scopes,
			"until_ms", until)
		return a.saveState()
	default:
		return fmt.Errorf("service %q (on or off)", m.GetService())
	}
	switch m.GetMcpAlways() {
	case "":
	case "on", "off":
		st.MCPAlways = m.GetMcpAlways() == "on"
		if !m.GetOn() {
			a.mu.Lock()
			a.state.Debug.MCPAlways = st.MCPAlways
			a.mu.Unlock()
			a.log.Info("debug: the permanent consent for MCP", "on", st.MCPAlways)
			return a.saveState()
		}
	default:
		return fmt.Errorf("mcp-always %q (on or off)", m.GetMcpAlways())
	}
	// Plan 65 §5: only the withdrawal ends the session of an admin under a grant without the end by the user. S-491
	// (SR-2026-12-23): debug on is refused too, because an own session of the user replaces the session of the admin.
	if (m.GetOn() || st.UntilMs == 0) && st.Grant != nil && st.Grant.NoUserEnd {
		a.debug.mu.Lock()
		admin := a.debug.admin
		a.debug.mu.Unlock()
		if adminUntil(st, admin, a.opt.Now().UnixMilli()) != 0 {
			if m.GetOn() {
				return errors.New("a session of an admin is open under the debug grant of this device, and the grant " +
					"does not permit you to replace it; the withdrawal of the grant ends it (magrathea debug grant withdraw)")
			}
			return errors.New("the debug grant of this device does not permit you to end a session of an admin; " +
				"the withdrawal of the grant ends it (magrathea debug grant withdraw)")
		}
	}
	next := st
	next.UntilMs, next.Scopes, next.MCP = 0, nil, false
	var d time.Duration
	if m.GetOn() {
		d = time.Duration(m.GetForMs()) * time.Millisecond
		if d == 0 {
			d = debugDefault
		}
		if d < time.Minute || d > debugMax {
			return fmt.Errorf("the duration %s (1m to %s)", d, debugMax)
		}
		scopes := m.GetScopes()
		if len(scopes) == 0 {
			scopes = debugScopes
		}
		for _, s := range scopes {
			if !slices.Contains(debugScopes, s) {
				return fmt.Errorf("scope %q (state, network, logs, metrics)", s)
			}
		}
		next.Scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
		next.MCP = m.GetMcp() || st.MCPAlways
	}
	// S-28: the signed session has the time of the node (its replay check); the local consent ends by the local clock.
	var signedUntil int64
	next.TimeMs, signedUntil, next.UntilMs = debugTimes(a.opt.Now(), a.clock.Offset(), st.TimeMs, d)
	session := &raftv1.DebugSession{DeviceId: a.state.DeviceID, UntilMs: signedUntil, Scopes: next.Scopes, Mcp: next.MCP,
		TimeMs: next.TimeMs}
	signed, err := sign.SignMessage(sign.PurposeDebugSession, session, a.signer())
	if err != nil {
		return err
	}
	// S-27: the end of a session is local first: a node that does not take the report can not keep the consent. The
	// end of the session of an admin starts the pause of the debug grant (release 0.40). Plan 65 §5: not under a grant
	// without the end by the user (only the withdrawal ends that session).
	if !m.GetOn() {
		a.endAdminByUser()
		a.mu.Lock()
		a.state.Debug.UntilMs, a.state.Debug.Scopes, a.state.Debug.MCP = 0, nil, false
		a.mu.Unlock()
		if err := a.saveState(); err != nil {
			return err
		}
	}
	c := a.newClient()
	if err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.ReportDebug(ctx, connect.NewRequest(&apiv1.ReportDebugRequest{Session: signed}))
		return err
	}); err != nil {
		if !m.GetOn() {
			return fmt.Errorf("the session is off on this device; the report to the node failed (the node ends it at its "+
				"time): %w", err)
		}
		return err
	}
	a.mu.Lock()
	// The grant and the session of an admin can change during the report (endAdminLocally, a long-poll): keep them.
	cur := a.state.Debug
	next.Grant, next.GrantTimeMs, next.AdminMs, next.AdminSeenMs = cur.Grant, cur.GrantTimeMs, cur.AdminMs, cur.AdminSeenMs
	next.AdminEndedMs, next.PauseUntilMs = cur.AdminEndedMs, cur.PauseUntilMs
	a.state.Debug = next
	a.mu.Unlock()
	a.log.Info("debug session", "on", m.GetOn(), "until", time.UnixMilli(next.UntilMs), "scopes", next.Scopes, "mcp", next.MCP)
	return a.saveState()
}

// DebugStatus returns the session, the consent and the queries.
func (a *Agent) DebugStatus() *localv1.GetDebugResponse {
	a.mu.RLock()
	st := a.state.Debug
	a.mu.RUnlock()
	out := &localv1.GetDebugResponse{McpAlways: st.MCPAlways, Service: st.Service, ServiceScopes: st.ServiceScopes,
		ServiceUntilMs: st.ServiceUntilMs}
	if st.UntilMs > a.opt.Now().UnixMilli() {
		out.UntilMs, out.Scopes, out.Mcp = st.UntilMs, st.Scopes, st.MCP
	}
	if g := st.Grant; g != nil {
		out.Grant = &localv1.LocalGrant{DocumentId: g.DocumentID, Version: g.Version, Hash: g.Hash, Title: g.Title,
			Limits: g.limits(), AcceptedMs: g.AcceptedMs, EndMs: g.EndMs}
	}
	now := a.opt.Now().UnixMilli()
	if st.PauseUntilMs > now && (st.Grant == nil || !st.Grant.NoUserEnd) { // the pause applies only then
		out.PauseUntilMs = st.PauseUntilMs
	}
	a.debug.mu.Lock()
	out.ServerUntilMs = a.debug.serverUntil
	if until := adminUntil(st, a.debug.admin, now); until > 0 {
		out.AdminUntilMs, out.Admin = until, a.debug.admin.admin
	}
	for _, q := range slices.Backward(a.debug.recent) {
		out.Queries = append(out.Queries, q)
	}
	a.debug.mu.Unlock()
	return out
}

// adminStatement takes the statement of the voters about the session of an admin under a debug grant of the version
// 3 (plan 65 §5, question 561): with a valid one, its scopes, MCP flag and end are the session; without one, the
// session has no statement and the agent does not answer in it.
func (a *Agent) adminStatement(admin *adminSession, signed *signv1.Signed) {
	a.mu.RLock()
	g, chain, deviceID, fpHex := a.state.Debug.Grant, a.chain, a.state.DeviceID, a.state.Fingerprint
	a.mu.RUnlock()
	if admin.startMs == 0 || g == nil || g.Generator < 3 || chain == nil {
		return
	}
	fp, err := hex.DecodeString(fpHex)
	if err != nil {
		return
	}
	st, err := checkAdminStatement(signed, fp, chain.Current(), deviceID, g, admin.startMs, a.opt.Now())
	if err != nil {
		a.log.Info("debug: the session of an admin has no valid statement of the voters", "admin", admin.admin,
			"error", err)
		return
	}
	admin.stmt, admin.scopes, admin.mcp, admin.untilMs = st, st.GetScopes(), st.GetMcp(), st.GetUntilMs()
}

// knownDebugQueries are the open queries that the agent has: the long-poll returns only for another one.
func (a *Agent) knownDebugQueries() []string {
	a.debug.mu.Lock()
	defer a.debug.mu.Unlock()
	return slices.Sorted(maps.Keys(a.debug.known))
}

// answerDebug answers the new queries of the long-poll.
func (a *Agent) answerDebug(ctx context.Context, c *client, resp *apiv1.WatchConfigResponse) {
	admin := adminSession{untilMs: resp.GetDebugUntilMs(), scopes: resp.GetDebugScopes(), mcp: resp.GetDebugMcp(),
		admin: resp.GetDebugAdmin(), startMs: resp.GetDebugAdminMs()}
	if admin.admin == "" {
		admin.startMs = 0
	}
	a.adminStatement(&admin, resp.GetDebugAdminStatement())
	if a.noteAdminSession(admin) {
		a.log.Info("debug: an admin started a debug session on this device", "admin", admin.admin, "scopes", admin.scopes)
		go func() { // S-191: the grant of a new version or a retired one ends here too
			a.mu.RLock()
			joined := a.chain != nil && len(a.state.Endpoints) > 0
			a.mu.RUnlock()
			if !joined {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, _, _ = a.fetchGrants(ctx)
		}()
	}
	a.debug.mu.Lock()
	a.debug.serverUntil = resp.GetDebugUntilMs()
	a.debug.admin = admin
	var todo []*apiv1.DebugQueryInfo
	open := map[string]bool{}
	for _, q := range resp.GetDebugQueries() {
		open[q.GetId()] = true
		if !a.debug.known[q.GetId()] {
			todo = append(todo, q)
		}
	}
	// Forget the queries that are not open any more (the long-poll sends only open ones).
	for id := range a.debug.known {
		if !open[id] {
			delete(a.debug.known, id)
		}
	}
	for _, q := range todo {
		a.debug.known[q.GetId()] = true
	}
	a.debug.mu.Unlock()
	for _, q := range todo {
		data, qerr := a.debugData(ctx, q)
		lq := &localv1.LocalDebugQuery{Id: q.GetId(), Scope: q.GetScope(), Level: q.GetLevel(), Debugger: q.GetDebugger(),
			Origin: q.GetOrigin(), TimeMs: q.GetTimeMs()}
		body := &raftv1.DebugAnswerBody{QueryId: q.GetId(), DeviceId: a.state.DeviceID, Data: data,
			TimeMs: a.opt.Now().Add(a.clock.Offset()).UnixMilli()}
		if qerr != nil {
			body.Error, body.Data = qerr.Error(), nil
		}
		err := func() error {
			signed, err := sign.SignMessage(sign.PurposeDebugAnswer, body, a.signer())
			if err != nil {
				return err
			}
			return c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
				_, err := s.ReportDebug(ctx, connect.NewRequest(&apiv1.ReportDebugRequest{Answer: signed}))
				return err
			})
		}()
		switch {
		case err != nil:
			lq.Error = err.Error()
		case qerr != nil:
			lq.Error, lq.AnsweredMs = qerr.Error(), body.GetTimeMs()
		default:
			lq.AnsweredMs = body.GetTimeMs()
		}
		a.log.Info("debug query", "query", q.GetId(), "scope", q.GetScope(), "debugger", q.GetDebugger(),
			"origin", q.GetOrigin(), "bytes", len(body.GetData()), "error", lq.Error)
		a.debug.mu.Lock()
		a.debug.recent = append(a.debug.recent, lq)
		if len(a.debug.recent) > debugRecent {
			a.debug.recent = a.debug.recent[len(a.debug.recent)-debugRecent:]
		}
		if err != nil {
			delete(a.debug.known, q.GetId()) // the next long-poll tries again
		}
		a.debug.mu.Unlock()
	}
}

// debugData is the answer to a query: JSON (state, network) or text (logs, metrics), at most 256 KiB.
func (a *Agent) debugData(_ context.Context, q *apiv1.DebugQueryInfo) ([]byte, error) {
	a.mu.RLock()
	st := a.state.Debug
	a.mu.RUnlock()
	a.debug.mu.Lock()
	admin := a.debug.admin
	a.debug.mu.Unlock()
	now := a.opt.Now().UnixMilli()
	if err := debugConsent(st, admin, now, q); err != nil {
		return nil, err
	}
	gen := sessionGenerator(st, admin, now)
	full, history := gen >= 2, gen >= 3 // S-467; plan 65 step b
	pj := protojson.MarshalOptions{UseProtoNames: true}
	switch q.GetScope() {
	case "state":
		status := a.Status()
		status.Tunnels = nil
		b := a.currentBundle()
		m := map[string]any{"agent_version": Version, "platform": runtime.GOOS + "/" + runtime.GOARCH}
		if !full { // S-467: the text of a grant of the version 1 does not name the local networks
			for _, o := range status.GetRouteOverlaps() {
				o.Network = ""
			}
		}
		if raw, err := pj.Marshal(status); err == nil {
			m["status"] = json.RawMessage(raw)
		}
		if raw, err := pj.Marshal(a.localSettings()); err == nil {
			m["settings"] = json.RawMessage(raw)
		}
		if b != nil {
			m["config_version"], m["config_hash"] = b.GetConfigVersion(), fmt.Sprintf("%x", b.GetConfigHash())
		}
		return limitJSON(m)
	case "network":
		status := a.Status()
		m := map[string]any{"nebula_running": status.GetNebulaRunning(), "nebula_error": status.GetNebulaError()}
		if raw, err := pj.Marshal(&localv1.GetStatusResponse{Tunnels: status.GetTunnels(), Dns: status.GetDns(),
			Exit: status.GetExit()}); err == nil {
			m["network"] = json.RawMessage(raw)
		}
		if full { // question 535; S-467: not under a grant of the version 1
			m["host"] = a.hostNetwork()
		}
		if history { // plan 65 step b: the new tunnels; not under a grant of the version 1 or 2
			list := []json.RawMessage{}
			for _, c := range a.connects() {
				if raw, err := pj.Marshal(c); err == nil {
					list = append(list, raw)
				}
			}
			m["connects"] = list
		}
		return limitJSON(m)
	case "logs":
		level := slog.LevelInfo
		switch q.GetLevel() {
		case "debug":
			level = slog.LevelDebug
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}
		return a.logsAnswer(level, full), nil
	case "metrics":
		g, ok := a.opt.Registry.(prometheus.Gatherer)
		if !ok {
			return nil, errors.New("this agent exports no metrics")
		}
		mfs, err := g.Gather()
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
		for _, mf := range mfs {
			if mf.GetName() == connectSecondsName && !history { // plan 65 step b
				continue
			}
			if err := enc.Encode(mf); err != nil {
				return nil, err
			}
			if buf.Len() > debugAnswerMax {
				return buf.Bytes()[:debugAnswerMax], nil
			}
		}
		return buf.Bytes(), nil
	}
	return nil, fmt.Errorf("scope %q", q.GetScope())
}

// debugConsent is the local check of a query (S-01): the node can be not honest, so the agent answers only with a
// current consent on this device. A session that the user turned on: its time, its scopes, and MCP only with its
// consent. A service device (the admin turned the session on, question 146): only with the local consent `magrathea
// debug service on`; the state machine checked the scope; MCP only with mcp-always.
//
// Release 0.40 (plan 47 §6.1): the session of an admin on a device of a user only in the limits of the debug grant
// that this device accepted (grantConsent).
func debugConsent(st DebugState, admin adminSession, now int64, q *apiv1.DebugQueryInfo) error {
	if st.UntilMs <= now {
		if in, err := grantConsent(st, admin, now, q); in {
			return err
		}
	}
	switch {
	case st.UntilMs > now:
		if !slices.Contains(st.Scopes, q.GetScope()) {
			return fmt.Errorf("the debug session of this device does not give the scope %s", q.GetScope())
		}
		if q.GetOrigin() != "" && !st.MCP {
			return fmt.Errorf("the user of this device did not permit the queries of MCP sessions")
		}
		return nil
	case st.Service:
		if st.ServiceUntilMs > 0 && st.ServiceUntilMs <= now {
			return errors.New("the consent for the sessions of an admin ended (magrathea debug service on)")
		}
		if len(st.ServiceScopes) > 0 && !slices.Contains(st.ServiceScopes, q.GetScope()) {
			return fmt.Errorf("the consent for the sessions of an admin does not give the scope %s", q.GetScope())
		}
		if q.GetOrigin() != "" && !st.MCPAlways {
			return fmt.Errorf("this device does not permit the queries of MCP sessions (mcp-always off)")
		}
		return nil
	}
	return errors.New("no debug session on this device (the user did not turn it on; for a service device: magrathea debug service on)")
}

// sessionGenerator is the generator version of the text that the user read for the session of a query: the current
// version in a session that the user turned on (the user read the current question), else the version of the debug
// grant of the session of an admin. The answer gives only the data that this text names: version 1 (S-467,
// SR-2026-12-22) not the local networks, the DNS servers of the local network and the lines of Nebula; versions 1 and
// 2 (plan 65 step b) not the new tunnels and their histogram.
func sessionGenerator(st DebugState, admin adminSession, now int64) uint32 {
	if st.UntilMs <= now && st.Grant != nil && adminUntil(st, admin, now) > 0 {
		return st.Grant.Generator
	}
	return consent.DebugGrantGenerator
}

func limitJSON(m map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b) > debugAnswerMax {
		return nil, fmt.Errorf("the answer has %d bytes (at most %d)", len(b), debugAnswerMax)
	}
	return b, nil
}

func (l *localService) SetDebug(ctx context.Context, req *connect.Request[localv1.SetDebugRequest]) (*connect.Response[localv1.SetDebugResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	if err := l.a.SetDebug(ctx, req.Msg); err != nil {
		if connect.CodeOf(err) != connect.CodeUnknown {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("debug session through the agent socket", "caller", p, "on", req.Msg.GetOn())
	return connect.NewResponse(&localv1.SetDebugResponse{Debug: l.a.DebugStatus()}), nil
}

func (l *localService) GetDebug(ctx context.Context, _ *connect.Request[localv1.GetDebugRequest]) (*connect.Response[localv1.GetDebugResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(l.a.DebugStatus()), nil
}

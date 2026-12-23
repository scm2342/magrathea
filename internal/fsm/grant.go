package fsm

// The debug grant (release 0.40, plan 47 §6.1, ADR-0077): an owner publishes a document of the kind grant with the
// limits of the debug sessions of an admin; a device accepts it with its device key (RECORD_GRANT); then an owner or
// an admin can start a debug session on the device of a user (operation 54) in the limits, without the user. Only
// owners approve the document (the approver role owner). The agent checks each session against its own copy of the
// grant; the state machine checks it too, so that a debugger gets nothing outside the limits from an honest device.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/sign"
)

// featureDebugGrant (release 0.40, plan 47 §11): the documents of the kind grant, RECORD_GRANT, and operation 54 for
// a device of a user with an accepted debug grant. A node of an older release refuses all three.
const featureDebugGrant = "check/debug-grant"

// grantInfo is the debug grant or the reporting grant that a device accepted.
type grantInfo struct {
	docID      string
	version    uint32
	hash       []byte
	limits     *signv1.DebugGrant
	reporting  *signv1.ReportingGrant // the type reporting (plan 65 §3)
	acceptedMs int64
	endMs      int64
}

// grantLimits checks the part of PutDocument of a debug grant and returns the normalized limits: the gate, only
// owners, not required, the end of the grant at most 365 days, and one debug grant in the network.
func (c *changeSet) grantLimits(ctx context.Context, o *raftv1.PutDocument) (*signv1.DebugGrant, error) {
	if open, err := gateOpen(ctx, c.apply, featureDebugGrant); err != nil {
		return nil, err
	} else if !open {
		return nil, reject("PutDocument: a debug grant needs release 0.40 on all server nodes")
	}
	if err := c.require(rolesRBAC, "PutDocument of a debug grant"); err != nil {
		return nil, err
	}
	if o.GetRequired() {
		if err := c.debugGrantRequirable(ctx, "PutDocument"); err != nil {
			return nil, err
		}
	}
	if o.GetAcceptValidMs() > consent.MaxGrantValid.Milliseconds() {
		return nil, reject("PutDocument: the end of a debug grant is at most %s after the acceptance", consent.MaxGrantValid)
	}
	limits, err := consent.NormalizeDebugGrant(o.GetDebugGrant())
	if err != nil {
		return nil, reject("PutDocument: the debug grant: %v", err)
	}
	// Plan 65 §5 (question 556): the new limits are in the text of the generator version 3 only. With it, the end of
	// the grant is a date in the hashed limits, not the validity of the acceptance (R-03).
	if open, err := gateOpen(ctx, c.apply, featureAdminSession); err != nil {
		return nil, err
	} else if !open && consent.NewGrantLimits(limits) {
		return nil, reject("PutDocument: a session without an end, without the end by the user, or the end of the grant " +
			"as a date need release 0.53 on all server nodes")
	} else if open {
		// A validity (the frontends, an edit of an older grant) becomes the date: the publication plus the validity.
		if v := o.GetAcceptValidMs(); v != 0 {
			if limits.GetEndMs() != 0 {
				return nil, reject("PutDocument: a debug grant has the end as a date or as a validity, not both")
			}
			limits.EndMs = c.now + v // PutDocument stores no validity for the version 3 (documentValid)
		}
		if limits.GetEndMs() != 0 && limits.GetEndMs() <= c.now {
			return nil, reject("PutDocument: the end of the debug grant is in the past")
		}
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL
		AND id <> ?`, c.net.id, consent.TypeDebugGrant, o.GetDocumentId()).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, reject("PutDocument: the network has a debug grant (change it, or retire it first)")
	}
	return limits, nil
}

// debugGrantRequirable refuses a required debug grant (plan 65 §6, question 548) without the gate
// check/grant-required, without the text of the generator version 3 (the gate check/admin-session: the end of the
// grant is in the hashed limits), or without the device feature device/debug-grant in the phase enabled (an agent of
// an older release can not accept it). The callers check that only owners change it.
func (c *changeSet) debugGrantRequirable(ctx context.Context, what string) error {
	for _, f := range []string{featureGrantRequired, featureAdminSession} {
		if open, err := gateOpen(ctx, c.apply, f); err != nil {
			return err
		} else if !open {
			return reject("%s: a required debug grant needs release 0.53 on all server nodes", what)
		}
	}
	st, err := loadDeviceFeature(ctx, c.tx, c.net.id, DeviceFeatureDebugGrant)
	if err != nil {
		return err
	}
	if st.phase != "enabled" {
		return reject("%s: a required debug grant needs the device feature %s in the phase enabled (now %s): "+
			"magrathea admin features enable %s", what, DeviceFeatureDebugGrant, st.phase, DeviceFeatureDebugGrant)
	}
	return nil
}

// documentKind returns the kind of a document ("" when it does not exist).
func documentKind(ctx context.Context, q querier, id string) (string, error) {
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind FROM documents WHERE id = ?`, id).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return kind, err
}

// marshalLimits is the stored form of the limits (nil: an acknowledgement).
func marshalLimits(g *signv1.DebugGrant) ([]byte, error) {
	if g == nil {
		return nil, nil
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(g)
}

// unmarshalLimits reads the stored limits (nil: none).
func unmarshalLimits(b []byte) (*signv1.DebugGrant, error) {
	if b == nil {
		return nil, nil
	}
	g := &signv1.DebugGrant{}
	return g, proto.Unmarshal(b, g)
}

// targetApplies reports whether the target of a document selects the device or its user (network, group:<name>).
func targetApplies(ctx context.Context, q querier, networkID, target, userID, deviceID string) (bool, error) {
	if target == "network" {
		return true, nil
	}
	name, ok := strings.CutPrefix(target, "group:")
	if !ok {
		return false, nil
	}
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM groups g WHERE g.network_id = ? AND g.deleted_ms IS NULL AND g.name = ?
		AND (EXISTS (SELECT 1 FROM user_groups ug WHERE ug.group_id = g.id AND ug.user_id = ?)
			OR EXISTS (SELECT 1 FROM device_groups dg WHERE dg.group_id = g.id AND dg.device_id = ?))`,
		networkID, name, userID, deviceID).Scan(&n)
	return n > 0, err
}

// grantDocument is the debug grant (or the reporting grant) of the network that applies to the device of the user,
// in its current version (nil: none).
type grantDocument struct {
	id, target, typ string
	version         uint32
	hash            []byte
	limits          *signv1.DebugGrant
	reporting       *signv1.ReportingGrant
	validMs         int64
}

// endMs is the end of the grant in its hashed limits (0: none).
func (g *grantDocument) endMs() int64 {
	if g.reporting != nil {
		return g.reporting.GetEndMs()
	}
	return g.limits.GetEndMs()
}

func liveGrant(ctx context.Context, q querier, networkID, userID, deviceID string) (*grantDocument, error) {
	return liveGrantType(ctx, q, networkID, consent.TypeDebugGrant, userID, deviceID)
}

// liveGrantType is liveGrant for the type debug-grant or reporting (one document of each type in a network).
func liveGrantType(ctx context.Context, q querier, networkID, typ, userID, deviceID string) (*grantDocument, error) {
	g := &grantDocument{typ: typ}
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT d.id, d.target, d.version, d.accept_valid_ms, v.hash, v.limits FROM documents d
		JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.kind = 'grant' AND d.type = ? AND d.retired_ms IS NULL ORDER BY d.id LIMIT 1`,
		networkID, typ).Scan(&g.id, &g.target, &g.version, &g.validMs, &g.hash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if typ == consent.TypeReporting {
		if g.reporting, err = unmarshalReporting(raw); err != nil || g.reporting == nil {
			return nil, fmt.Errorf("the limits of reporting grant %s: %v", g.id, err)
		}
	} else if g.limits, err = unmarshalLimits(raw); err != nil || g.limits == nil {
		return nil, fmt.Errorf("the limits of debug grant %s: %v", g.id, err)
	}
	ok, err := targetApplies(ctx, q, networkID, g.target, userID, deviceID)
	if err != nil || !ok {
		return nil, err
	}
	return g, nil
}

// deviceGrant returns the debug grant that the device accepted in the current version, and that did not end at now
// (nil: none). Only a device of a user has one.
func deviceGrant(ctx context.Context, q querier, networkID, deviceID string, now int64) (*grantInfo, error) {
	return deviceGrantType(ctx, q, networkID, consent.TypeDebugGrant, deviceID, now)
}

// deviceGrantType is deviceGrant for the type debug-grant or reporting.
func deviceGrantType(ctx context.Context, q querier, networkID, typ, deviceID string, now int64) (*grantInfo, error) {
	var user sql.NullString
	err := q.QueryRowContext(ctx, `SELECT owner_user_id FROM devices WHERE id = ? AND network_id = ?`, deviceID, networkID).
		Scan(&user)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !user.Valid) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g, err := liveGrantType(ctx, q, networkID, typ, user.String, deviceID)
	if err != nil || g == nil {
		return nil, err
	}
	var action string
	var version uint32
	var at, end int64
	err = q.QueryRowContext(ctx, `SELECT action, version, time_ms, end_ms FROM consent_records WHERE device_id = ?
		AND document_id = ? AND accepter = 'device' ORDER BY time_ms DESC, id DESC LIMIT 1`, deviceID, g.id).
		Scan(&action, &version, &at, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if action != "accept" || version != g.version || (end > 0 && end <= now) {
		return nil, nil
	}
	if e := g.endMs(); e != 0 { // plan 65 §5 (R-03): the end of the grant in the hashed limits
		if e <= now {
			return nil, nil
		}
		end = e
	}
	return &grantInfo{docID: g.id, version: g.version, hash: g.hash, limits: g.limits, reporting: g.reporting,
		acceptedMs: at, endMs: end}, nil
}

// AdminSessions returns the open sessions of the admins under a debug grant of the generator version 3 at now (plan
// 65 §5, question 561): the voters sign a statement only for these.
func AdminSessions(ctx context.Context, q querier, now int64) ([]*signv1.AdminSessionStatement, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, network_id, debug_admin_ms, debug_until_ms, debug_scopes, debug_mcp
		FROM devices WHERE debug_admin_user_id IS NOT NULL AND debug_until_ms > ?`, now)
	if err != nil {
		return nil, err
	}
	type open struct {
		s       *signv1.AdminSessionStatement
		network string
		scopes  string
	}
	var list []open
	for rows.Next() {
		o := open{s: &signv1.AdminSessionStatement{}}
		if err := rows.Scan(&o.s.DeviceId, &o.network, &o.s.StartMs, &o.s.UntilMs, &o.scopes, &o.s.Mcp); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*signv1.AdminSessionStatement
	for _, o := range list {
		g, err := deviceGrant(ctx, q, o.network, o.s.GetDeviceId(), now)
		if err != nil {
			return nil, err
		}
		if g == nil {
			continue
		}
		var gen uint32
		if err := q.QueryRowContext(ctx, `SELECT generator FROM document_versions WHERE document_id = ? AND version = ?`,
			g.docID, g.version).Scan(&gen); err != nil {
			return nil, err
		}
		if gen < 3 {
			continue
		}
		if o.scopes != "" {
			o.s.Scopes = slices.Sorted(slices.Values(strings.Split(o.scopes, ",")))
		}
		o.s.GrantHash = g.hash
		out = append(out, o.s)
	}
	return out, nil
}

// grantDebugSession is operation 54 for a device of a user (plan 47 §6.1): on only in the limits of the debug grant
// that the device accepted; off at each time (the safe direction).
func (c *changeSet) grantDebugSession(ctx context.Context, o *raftv1.SetDebugSession, state string) error {
	if o.GetUntilMs() == 0 {
		return c.exec(ctx, `UPDATE devices SET debug_until_ms = 0, debug_mcp = 0, debug_admin_user_id = NULL WHERE id = ?`,
			o.GetDeviceId())
	}
	g, err := deviceGrant(ctx, c.tx, c.net.id, o.GetDeviceId(), c.now)
	if err != nil {
		return err
	}
	if g == nil {
		return reject("SetDebugSession: device %s has a user and did not accept the debug grant of the network; only the "+
			"user turns on its debug session", o.GetDeviceId())
	}
	if state != "active" {
		return reject("SetDebugSession: device %s is %s", o.GetDeviceId(), state)
	}
	if on, err := debugAllowed(ctx, c.tx, c.net.id); err != nil {
		return err
	} else if !on {
		return reject("SetDebugSession: the network does not permit debug sessions")
	}
	l := g.limits
	if o.GetUntilMs() == consent.SessionNoEnd { // plan 65 §5: a session without an end
		if !l.GetNoSessionEnd() {
			return reject("SetDebugSession: the debug grant of device %s permits no session without an end", o.GetDeviceId())
		}
		if err := checkDebugSession(c.now+1, c.now, o.GetScopes()); err != nil {
			return err
		}
		if slices.Contains(o.GetScopes(), "logs") {
			return reject("SetDebugSession: a session without an end gets no scope logs")
		}
	} else if err := checkDebugSession(o.GetUntilMs(), c.now, o.GetScopes()); err != nil {
		return err
	} else if !l.GetNoSessionEnd() && o.GetUntilMs()-c.now > l.GetMaxSessionMs() {
		return reject("SetDebugSession: the debug grant of device %s permits sessions of at most %s", o.GetDeviceId(),
			consent.Words(msDuration(l.GetMaxSessionMs())))
	}
	for _, s := range o.GetScopes() {
		if !slices.Contains(l.GetScopes(), s) {
			return reject("SetDebugSession: the debug grant of device %s does not give the scope %s (it gives %s)",
				o.GetDeviceId(), s, strings.Join(l.GetScopes(), ", "))
		}
	}
	if o.GetMcp() && !l.GetMcp() {
		return reject("SetDebugSession: the debug grant of device %s does not permit the queries of MCP sessions", o.GetDeviceId())
	}
	var until, ended int64
	var admin sql.NullString
	if err := c.tx.QueryRowContext(ctx, `SELECT debug_until_ms, debug_admin_user_id, debug_ended_ms FROM devices WHERE id = ?`,
		o.GetDeviceId()).Scan(&until, &admin, &ended); err != nil {
		return err
	}
	if until > c.now && !admin.Valid {
		return reject("SetDebugSession: the user of device %s has an open debug session", o.GetDeviceId())
	}
	if ended > 0 && c.now < ended+l.GetPauseMs() {
		return reject("SetDebugSession: the user of device %s ended a debug session; no session of an admin for %s after it",
			o.GetDeviceId(), consent.Words(msDuration(l.GetPauseMs())))
	}
	sorted := slices.Compact(slices.Sorted(slices.Values(o.GetScopes())))
	c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("a debug session on the device of a user, without the user: "+
		"under the debug grant %s version %d that the device accepted", g.docID, g.version))
	return c.exec(ctx, `UPDATE devices SET debug_until_ms = ?, debug_scopes = ?, debug_mcp = ?, debug_admin_user_id = ?,
		debug_admin_ms = ? WHERE id = ?`, o.GetUntilMs(), strings.Join(sorted, ","), o.GetMcp(), c.author, c.now,
		o.GetDeviceId())
}

// endAdminSessions ends the debug sessions that an admin started under a grant (a retired grant), at now.
func endAdminSessions(ctx context.Context, tx *sql.Tx, networkID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE devices SET debug_until_ms = 0, debug_mcp = 0, debug_admin_user_id = NULL
		WHERE network_id = ? AND debug_admin_user_id IS NOT NULL`, networkID)
	return err
}

// applyRecordGrant is the node command RECORD_GRANT (plan 47 §6.1): the acceptance or the withdrawal of a device
// grant that the device signed (accepter device). A node can not make one: it has no device key. A withdrawal ends
// the session of an admin on the device at once.
func applyRecordGrant(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	if open, err := gateOpen(ctx, a, featureDebugGrant); err != nil {
		return err
	} else if !open {
		return reject("RECORD_GRANT needs release 0.40 on all server nodes")
	}
	p := &raftv1.RecordGrant{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordGrant")
	}
	acc := &signv1.Acceptance{}
	if err := proto.Unmarshal(p.GetAcceptance().GetBody(), acc); err != nil {
		return reject("malformed acceptance")
	}
	if acc.GetVersion() != 1 || acc.GetNetworkId() != net.id || acc.GetAccepter() != consent.AccepterDevice ||
		(acc.GetAction() != "accept" && acc.GetAction() != "withdraw") {
		return reject("grant: network %q, accepter %q, action %q", acc.GetNetworkId(), acc.GetAccepter(), acc.GetAction())
	}
	key, err := userDeviceKey(ctx, a, net.id, acc.GetUserId(), acc.GetDeviceId())
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeConsent, p.GetAcceptance(), key); err != nil {
		return reject("grant: %v", err)
	}
	now := max(a.env.GetSubmittedMs(), a.hwm) // the seal of the entry
	if acc.GetTimeMs() > now+consentFuture.Milliseconds() {
		return reject("grant: the time is in the future")
	}
	var typ string
	if err := a.tx.QueryRowContext(ctx, `SELECT type FROM documents WHERE id = ? AND network_id = ?`, acc.GetDocumentId(),
		net.id).Scan(&typ); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if isDeviceGrant(typ) { // plan 47 §6.2, §6.3: a version for each device
		return recordDeviceGrant(ctx, a, net.id, typ, p, acc, now)
	}
	if typ == consent.TypeReporting { // plan 65 §3
		if open, err := gateOpen(ctx, a, featureReporting); err != nil {
			return err
		} else if !open {
			return reject("grant: a reporting grant needs release 0.53 on all server nodes")
		}
	} else {
		typ = consent.TypeDebugGrant
	}
	g, err := liveGrantType(ctx, a.tx, net.id, typ, acc.GetUserId(), acc.GetDeviceId())
	if err != nil {
		return err
	}
	if g == nil || g.id != acc.GetDocumentId() {
		return reject("grant: document %s is not a %s of this device", acc.GetDocumentId(), typ)
	}
	var version uint32
	err = a.tx.QueryRowContext(ctx, `SELECT version FROM document_versions WHERE document_id = ? AND hash = ?`, g.id,
		acc.GetHash()).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("grant: no version of document %s with this hash", g.id)
	}
	if err != nil {
		return err
	}
	if acc.GetAction() == "accept" {
		if version != g.version || !bytes.Equal(acc.GetHash(), g.hash) {
			return reject("grant: version %d of document %s is not the current version %d", version, g.id, g.version)
		}
		if e := g.endMs(); e != 0 && e <= now {
			return reject("grant: document %s ended", g.id)
		}
		want := int64(0)
		if g.validMs > 0 {
			want = acc.GetTimeMs() + g.validMs
		}
		if acc.GetEndMs() != want {
			return reject("grant: the end %d is not the end of the document (%d)", acc.GetEndMs(), want)
		}
	} else if acc.GetEndMs() != 0 {
		return reject("grant: a withdrawal has no end")
	}
	var last sql.NullInt64
	var count int
	if err := a.tx.QueryRowContext(ctx, `SELECT max(time_ms), count(*) FROM consent_records WHERE device_id = ? AND document_id = ?`,
		acc.GetDeviceId(), g.id).Scan(&last, &count); err != nil {
		return err
	}
	if last.Valid && acc.GetTimeMs() <= last.Int64 {
		return reject("grant: not newer than the last record of the device")
	}
	if count >= maxConsentRecords {
		return reject("grant: %d records of the device for document %s (the limit)", count, g.id)
	}
	raw, err := proto.Marshal(p.GetAcceptance())
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO consent_records (document_id, version, user_id, device_id, action, time_ms,
		recorded_ms, acceptance, accepter, end_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, g.id, version, acc.GetUserId(),
		acc.GetDeviceId(), acc.GetAction(), acc.GetTimeMs(), now, raw, consent.AccepterDevice, acc.GetEndMs()); err != nil {
		return err
	}
	if acc.GetAction() == "withdraw" && typ == consent.TypeDebugGrant {
		if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET debug_until_ms = 0, debug_mcp = 0, debug_admin_user_id = NULL
			WHERE id = ? AND debug_admin_user_id IS NOT NULL`, acc.GetDeviceId()); err != nil {
			return err
		}
	}
	return gateDevice(ctx, a, acc.GetDeviceId(), now) // plan 65 §6: a required debug grant or reporting grant
}

// debugWaiting is the debug grant of the device when it waits (plan 65 §5, §6): a required one, or one without the
// end of a session or without the end by the user (the notice at the publication, question 559 (b)), of the generator
// version 3, that the device did not accept in its current version, before the end of the grant. nil: none.
func debugWaiting(ctx context.Context, q querier, networkID, userID, deviceID string, created, now int64) (*waitingDoc, error) {
	return grantWaiting(ctx, q, networkID, consent.TypeDebugGrant, userID, deviceID, created, now)
}

// grantWaiting is debugWaiting for the type debug-grant or reporting (plan 65 §3, §6: a required reporting grant
// that the device did not accept in its current version, before the end of the grant).
func grantWaiting(ctx context.Context, q querier, networkID, typ, userID, deviceID string, created, now int64) (*waitingDoc, error) {
	g, err := liveGrantType(ctx, q, networkID, typ, userID, deviceID)
	if err != nil || g == nil {
		return nil, err
	}
	l := g.limits
	if e := g.endMs(); e != 0 && e <= now {
		return nil, nil
	}
	var required bool
	var grace, requiredMs, published int64
	var gen uint32
	var title string
	var enforced sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT d.required, d.grace_ms, d.required_ms, v.published_ms, v.generator, v.title,
		v.enforced_ms FROM documents d JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.id = ?`, g.id).Scan(&required, &grace, &requiredMs, &published, &gen, &title, &enforced); err != nil {
		return nil, err
	}
	if typ == consent.TypeReporting {
		if !required {
			return nil, nil
		}
	} else if gen < 3 || (!required && !l.GetNoSessionEnd() && !l.GetNoUserEnd()) {
		return nil, nil
	}
	var action string
	var version uint32
	var at int64
	err = q.QueryRowContext(ctx, `SELECT action, version, time_ms FROM consent_records WHERE device_id = ? AND document_id = ?
		AND accepter = 'device' ORDER BY time_ms DESC, id DESC LIMIT 1`, deviceID, g.id).Scan(&action, &version, &at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && action == "accept" && version == g.version {
		return nil, nil
	}
	w := &waitingDoc{id: g.id, typ: typ, title: title, hash: g.hash, required: required}
	if required {
		// S-218: the grace period counts from the requirement, the publication of the version, or the new device.
		w.deadline = max(published, requiredMs, created) + grace
		// Question 564: no grace period after a withdrawal of the required version; a withdrawal before the
		// requirement or of an older version keeps it.
		if err == nil && action == "withdraw" && version == g.version && at >= requiredMs {
			w.deadline, w.withdrawn = min(w.deadline, at), true
		}
		if enforced.Valid { // "enforce now"
			w.deadline = min(w.deadline, enforced.Int64)
		}
		w.overdue = w.deadline <= now || enforced.Valid
	}
	return w, nil
}

// gateDevice applies the gate to one device at now after a record of the device or its user (question 564, the gate
// check/grant-required): restricted at once when a required document is overdue (a withdrawal), else not restricted.
// Before the gate: only the end of the restriction (the withdrawal restricts at the next step).
func gateDevice(ctx context.Context, a *apply, deviceID string, now int64) error {
	w, err := waiting(ctx, a.tx, deviceID, now)
	if err != nil {
		return err
	}
	open, err := gateOpen(ctx, a, featureGrantRequired)
	if err != nil {
		return err
	}
	// A withdrawal is overdue at once, also when the clock of the device is ahead of the clock of the server (its
	// time is the deadline); before the gate, as the older releases: at the deadline.
	if !anyOverdue(w) && (!open || !anyWithdrawn(w)) {
		_, err := a.tx.ExecContext(ctx, `UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, deviceID)
		return err
	}
	if !open {
		return nil
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE devices SET consent_restricted_ms = ? WHERE id = ? AND state = 'active'
		AND consent_restricted_ms IS NULL`, now, deviceID)
	return err
}

// DeviceGrants returns the grant documents of the device in their current versions, with the acceptance of the
// device (the agent service ListGrants).
func DeviceGrants(ctx context.Context, q querier, deviceID string, now int64) ([]*apiv1.DeviceGrant, error) {
	var networkID string
	var user sql.NullString
	var service sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT network_id, owner_user_id, service_reporting_ms FROM devices WHERE id = ?`,
		deviceID).Scan(&networkID, &user, &service)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !user.Valid { // a service device: only the reporting grant that an owner requested (plan 65 §3.5)
		if knows, err := deviceReportsFeature(ctx, q, deviceID, DeviceFeatureReporting); err != nil || !knows ||
			!service.Valid {
			return nil, err
		}
		g, err := liveGrantType(ctx, q, networkID, consent.TypeReporting, "", deviceID)
		if err != nil || g == nil {
			return nil, err
		}
		d, err := DocumentByHash(ctx, q, g.id, nil)
		if err != nil {
			return nil, err
		}
		// AcceptedMs: the time of the request; the consent is on the host.
		return []*apiv1.DeviceGrant{{Document: d, AcceptedMs: service.Int64, EndMs: g.reporting.GetEndMs()}}, nil
	}
	devGrants, err := deviceGrantsOf(ctx, q, networkID, deviceID) // plan 47 §6.2, §6.3
	if err != nil {
		return nil, err
	}
	// Plan 65 §3: the reporting grant only for an agent that knows it (an agent of an older release refuses the list
	// with a type that it does not know).
	if knows, err := deviceReportsFeature(ctx, q, deviceID, DeviceFeatureReporting); err != nil {
		return nil, err
	} else if knows {
		if r, err := reportingDeviceGrant(ctx, q, networkID, user.String, deviceID, now); err != nil {
			return nil, err
		} else if r != nil {
			devGrants = append(devGrants, r)
		}
	}
	g, err := liveGrant(ctx, q, networkID, user.String, deviceID)
	if err != nil || g == nil {
		return devGrants, err
	}
	d, err := DocumentByHash(ctx, q, g.id, nil)
	if err != nil {
		return nil, err
	}
	out := &apiv1.DeviceGrant{Document: d}
	if info, err := deviceGrant(ctx, q, networkID, deviceID, now); err != nil {
		return nil, err
	} else if info != nil {
		out.AcceptedMs, out.EndMs = info.acceptedMs, info.endMs
	}
	return append([]*apiv1.DeviceGrant{out}, devGrants...), nil
}

// reportingDeviceGrant is the reporting grant of the network that applies to the device, with its acceptance (plan
// 65 §3.4; nil: none).
func reportingDeviceGrant(ctx context.Context, q querier, networkID, userID, deviceID string, now int64) (*apiv1.DeviceGrant, error) {
	g, err := liveGrantType(ctx, q, networkID, consent.TypeReporting, userID, deviceID)
	if err != nil || g == nil {
		return nil, err
	}
	d, err := DocumentByHash(ctx, q, g.id, nil)
	if err != nil {
		return nil, err
	}
	out := &apiv1.DeviceGrant{Document: d}
	if info, err := deviceGrantType(ctx, q, networkID, consent.TypeReporting, deviceID, now); err != nil {
		return nil, err
	} else if info != nil {
		out.AcceptedMs, out.EndMs = info.acceptedMs, info.endMs
	}
	return out, nil
}

// grantAccepted counts the devices with an acceptance of the current version of a grant at now (the view of the
// admins).
func grantAccepted(ctx context.Context, q querier, docID string, now int64) (uint32, error) {
	devs, err := column(ctx, q, `SELECT DISTINCT r.device_id FROM consent_records r JOIN devices d ON d.id = r.device_id
		WHERE r.document_id = ? AND d.state = 'active' ORDER BY r.device_id`, docID)
	if err != nil {
		return 0, err
	}
	var n uint32
	for _, dev := range devs {
		var networkID string
		if err := q.QueryRowContext(ctx, `SELECT network_id FROM devices WHERE id = ?`, dev).Scan(&networkID); err != nil {
			return 0, err
		}
		var typ string
		if err := q.QueryRowContext(ctx, `SELECT type FROM documents WHERE id = ?`, docID).Scan(&typ); err != nil {
			return 0, err
		}
		g, err := deviceGrantType(ctx, q, networkID, typ, dev, now)
		if err != nil {
			return 0, err
		}
		if g != nil && g.docID == docID {
			n++
		}
	}
	return n, nil
}

// msDuration is a duration in milliseconds.
func msDuration(ms int64) time.Duration { return time.Duration(ms) * time.Millisecond }

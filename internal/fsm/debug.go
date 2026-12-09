package fsm

// The debug mode (release 0.17, plans/11, plans/29; questions 135, 143, 144, 146). The user turns on a debug session
// on the device (the device signs it); an admin can turn it on for a device of a profile that permits it. A user with
// the role debugger queries the open session; the queries and the answers go through the state, so that a debugger
// and a device at different server nodes work. The answers come from the device: untrusted (ADR-0014).

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// featureDebugMode: the role debugger, the debug sessions, the queries and the answers (release 0.17).
const featureDebugMode = "check/debug-mode"

// The limits of the debug mode.
const (
	MaxDebugSession  = 7 * 24 * time.Hour
	MaxDebugAnswer   = 256 << 10
	DebugQueryLife   = time.Hour
	RoleDebugger     = "debugger"
	MaxDebugOrigin   = 64 // bytes
	maxDebugLevelLen = 8
)

// DebugScopes are the scopes of a debug session, in their order.
var DebugScopes = []string{"state", "network", "logs", "metrics"}

// gateRoles: the role debugger needs release 0.17 on all server nodes (a node of an older release rejects it).
func (c *changeSet) gateRoles(ctx context.Context, roles []string) error {
	if !slices.Contains(roles, RoleDebugger) {
		return nil
	}
	if on, err := gateOpen(ctx, c.apply, featureDebugMode); err != nil {
		return err
	} else if !on {
		return reject("the role debugger needs release 0.17 on all server nodes")
	}
	return nil
}

// checkDebugSession checks the fields of a session (until 0: off).
func checkDebugSession(until, now int64, scopes []string) error {
	if until == 0 {
		return nil
	}
	if until <= now || until > now+MaxDebugSession.Milliseconds() {
		return reject("the debug session ends at %d: after now and at most %s later", until, MaxDebugSession)
	}
	if len(scopes) == 0 {
		return reject("a debug session needs a scope (state, network, logs, metrics)")
	}
	for _, s := range scopes {
		if !slices.Contains(DebugScopes, s) {
			return reject("debug scope %q (state, network, logs, metrics)", s)
		}
	}
	return nil
}

// saveDebugSession stores the session of a device.
func saveDebugSession(ctx context.Context, tx *sql.Tx, deviceID string, until int64, scopes []string, mcp bool, at int64) error {
	sorted := slices.Clone(scopes)
	slices.Sort(sorted)
	_, err := tx.ExecContext(ctx, `UPDATE devices SET debug_until_ms = ?, debug_scopes = ?, debug_mcp = ?, debug_time_ms = ?
		WHERE id = ?`, until, strings.Join(slices.Compact(sorted), ","), mcp && until > 0, at, deviceID)
	return err
}

// debugAllowed reports the switch of the network.
func debugAllowed(ctx context.Context, q querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT debug_allowed FROM networks WHERE id = ?`, networkID).Scan(&on)
	return on, err
}

// applyDeviceDebugSession records the debug session that a device signed (the user turned it on or off).
func applyDeviceDebugSession(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.DeviceDebugSession{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed DeviceDebugSession")
	}
	sess := &raftv1.DebugSession{}
	if err := proto.Unmarshal(p.GetSession().GetBody(), sess); err != nil {
		return reject("malformed DebugSession")
	}
	var state string
	var key []byte
	var last int64
	err = a.tx.QueryRowContext(ctx, `SELECT state, signing_pubkey, debug_time_ms FROM devices WHERE id = ? AND network_id = ?`,
		sess.GetDeviceId(), net.id).Scan(&state, &key, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("unknown device %s", sess.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeDebugSession, p.GetSession(), sign.DeviceKey(key)); err != nil {
		return reject("the signature of the device: %v", err)
	}
	if err := a.fresh(sess.GetTimeMs()); err != nil {
		return err
	}
	if sess.GetTimeMs() <= last {
		return reject("the debug session (time %d) is not newer than the last one (%d)", sess.GetTimeMs(), last)
	}
	if sess.GetUntilMs() > 0 {
		if state != "active" {
			return reject("device %s is %s", sess.GetDeviceId(), state)
		}
		if on, err := debugAllowed(ctx, a.tx, net.id); err != nil {
			return err
		} else if !on {
			return reject("the network does not permit debug sessions")
		}
	}
	if err := checkDebugSession(sess.GetUntilMs(), sess.GetTimeMs(), sess.GetScopes()); err != nil {
		return err
	}
	// Release 0.40 (plan 47 §6.1): the session of the device replaces the session of an admin; the end of an open
	// session of an admin by the user starts the pause of the debug grant (the end of the own session does not).
	if open, err := gateOpen(ctx, a, featureDebugGrant); err != nil {
		return err
	} else if open {
		if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET debug_ended_ms = CASE WHEN ? = 0 AND debug_until_ms > ?
			AND debug_admin_user_id IS NOT NULL THEN ? ELSE debug_ended_ms END, debug_admin_user_id = NULL WHERE id = ?`,
			sess.GetUntilMs(), sess.GetTimeMs(), sess.GetTimeMs(), sess.GetDeviceId()); err != nil {
			return err
		}
	}
	return saveDebugSession(ctx, a.tx, sess.GetDeviceId(), sess.GetUntilMs(), sess.GetScopes(), sess.GetMcp(), sess.GetTimeMs())
}

// setDebugSession turns on (or off) the debug session of a device of a profile that permits it (operation 54,
// medium; question 146). A device of a user (also with a profile, S-01): only the user, on the device.
func (c *changeSet) setDebugSession(ctx context.Context, o *raftv1.SetDebugSession) error {
	if err := c.require(rolesAdmin, "SetDebugSession"); err != nil {
		return err
	}
	var permitted sql.NullBool
	var state string
	var user sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT d.state, d.owner_user_id, p.debug_permitted FROM devices d LEFT JOIN profiles p
		ON p.id = d.owner_profile_id WHERE d.id = ? AND d.network_id = ?`, o.GetDeviceId(), c.net.id).Scan(&state, &user,
		&permitted)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("SetDebugSession: unknown device %s", o.GetDeviceId())
	}
	if err != nil {
		return err
	}
	// S-01: a device with a user is a device of the user, also with a profile (question 195: an OIDC device gets the
	// profile of the rules).
	fixed, err := fixes0231(ctx, c.apply)
	if err != nil {
		return err
	}
	// Release 0.40 (plan 47 §6.1, ADR-0077): a device of a user in the limits of the debug grant that it accepted.
	if user.Valid && fixed {
		if open, err := gateOpen(ctx, c.apply, featureDebugGrant); err != nil {
			return err
		} else if open {
			return c.grantDebugSession(ctx, o, state)
		}
	}
	switch {
	case user.Valid && fixed || !permitted.Valid:
		return reject("SetDebugSession: device %s has a user; only the user turns on its debug session", o.GetDeviceId())
	case !permitted.Bool:
		return reject("SetDebugSession: the profile of device %s does not permit debug sessions", o.GetDeviceId())
	case o.GetUntilMs() > 0 && state != "active":
		return reject("SetDebugSession: device %s is %s", o.GetDeviceId(), state)
	}
	if o.GetUntilMs() > 0 {
		if on, err := debugAllowed(ctx, c.tx, c.net.id); err != nil {
			return err
		} else if !on {
			return reject("SetDebugSession: the network does not permit debug sessions")
		}
	}
	if err := checkDebugSession(o.GetUntilMs(), c.now, o.GetScopes()); err != nil {
		return err
	}
	return saveDebugSession(ctx, c.tx, o.GetDeviceId(), o.GetUntilMs(), o.GetScopes(), o.GetMcp(), c.now)
}

// setDebugAllowed permits or forbids the debug sessions of the network (operation 55); forbid ends all sessions.
func (c *changeSet) setDebugAllowed(ctx context.Context, o *raftv1.SetDebugAllowed) error {
	if err := c.require(rolesAdmin, "SetDebugAllowed"); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET debug_allowed = ? WHERE id = ?`, o.GetAllowed(), c.net.id); err != nil {
		return err
	}
	if o.GetAllowed() {
		return nil
	}
	return c.exec(ctx, `UPDATE devices SET debug_until_ms = 0, debug_mcp = 0 WHERE network_id = ?`, c.net.id)
}

// applyDebugQuery records a query of a debugger: the session of the debugger with the role debugger, an open
// session of the device with the scope, and for a query of an MCP session (an origin) the consent of the user.
func applyDebugQuery(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.DebugQuery{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed DebugQuery")
	}
	now := p.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	if !ids.Valid(ids.DebugQuery, p.GetId()) {
		return reject("debug query ID %q", p.GetId())
	}
	if !slices.Contains(DebugScopes, p.GetScope()) || len(p.GetLevel()) > maxDebugLevelLen || len(p.GetOrigin()) > MaxDebugOrigin {
		return reject("debug query: scope %q, level %q", p.GetScope(), p.GetLevel())
	}
	sess := &signv1.Session{}
	if err := proto.Unmarshal(p.GetSession().GetBody(), sess); err != nil {
		return reject("malformed session")
	}
	if err := verifySession(ctx, a, p.GetSession(), sess.GetUserId(), sess.GetDeviceId(), now, false); err != nil {
		return err
	}
	// S-222 (SR-2026-12-09b): the roles that act (a pending or lapsed debugger can not query, plan 47 §7.1).
	roles, err := column(ctx, a.tx, `SELECT r.role FROM acting_roles r JOIN users u ON u.id = r.user_id
		WHERE r.user_id = ? AND u.state = 'active'`, sess.GetUserId())
	if err != nil {
		return err
	}
	if !slices.Contains(roles, RoleDebugger) {
		return reject("debug query: the user is not an active user with the role debugger")
	}
	var until int64
	var scopes string
	var mcp bool
	err = a.tx.QueryRowContext(ctx, `SELECT debug_until_ms, debug_scopes, debug_mcp FROM devices WHERE id = ? AND network_id = ?
		AND state = 'active'`, p.GetDeviceId(), net.id).Scan(&until, &scopes, &mcp)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("debug query: no active device %s", p.GetDeviceId())
	}
	if err != nil {
		return err
	}
	switch {
	case until <= now:
		return reject("debug query: device %s has no open debug session", p.GetDeviceId())
	case !slices.Contains(strings.Split(scopes, ","), p.GetScope()):
		return reject("debug query: the debug session of device %s does not give the scope %s", p.GetDeviceId(), p.GetScope())
	case p.GetOrigin() != "" && !mcp:
		return reject("debug query: the user of device %s did not permit queries of %s (an MCP session)", p.GetDeviceId(),
			p.GetOrigin())
	}
	// The queries and answers go after one hour.
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM debug_queries WHERE created_ms < ?`, now-DebugQueryLife.Milliseconds()); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO debug_queries (id, network_id, device_id, user_id, scope, level, origin,
		created_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, p.GetId(), net.id, p.GetDeviceId(), sess.GetUserId(), p.GetScope(),
		p.GetLevel(), p.GetOrigin(), now)
	return err
}

// applyDebugAnswer records the answer of the device to an open query (signed by the device key).
func applyDebugAnswer(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.DebugAnswer{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed DebugAnswer")
	}
	body := &raftv1.DebugAnswerBody{}
	if err := proto.Unmarshal(p.GetAnswer().GetBody(), body); err != nil {
		return reject("malformed DebugAnswerBody")
	}
	if len(body.GetData()) > MaxDebugAnswer || len(body.GetError()) > 1024 {
		return reject("debug answer: %d bytes (at most %d)", len(body.GetData()), MaxDebugAnswer)
	}
	var device string
	var answered int64
	var key []byte
	err = a.tx.QueryRowContext(ctx, `SELECT q.device_id, q.answered_ms, d.signing_pubkey FROM debug_queries q
		JOIN devices d ON d.id = q.device_id WHERE q.id = ? AND q.network_id = ?`, body.GetQueryId(), net.id).
		Scan(&device, &answered, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("debug answer: no query %s (or older than one hour)", body.GetQueryId())
	}
	if err != nil {
		return err
	}
	switch {
	case device != body.GetDeviceId():
		return reject("debug answer: the query is for another device")
	case answered > 0:
		return reject("debug answer: query %s has its answer", body.GetQueryId())
	}
	if err := sign.VerifyAll(sign.PurposeDebugAnswer, p.GetAnswer(), sign.DeviceKey(key)); err != nil {
		return reject("debug answer: the signature of the device: %v", err)
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE debug_queries SET answered_ms = ?, data = ?, error = ? WHERE id = ?`,
		max(body.GetTimeMs(), 1), body.GetData(), body.GetError(), body.GetQueryId())
	return err
}

// DebugSessionRow is the debug session of a device for the server and the frontends.
type DebugSessionRow struct {
	DeviceID, Device string
	UntilMs          int64
	Scopes           []string
	MCP              bool
}

// DebugSessions returns the open debug sessions at now (ms), by name.
func DebugSessions(ctx context.Context, q querier, now int64) ([]DebugSessionRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, name, debug_until_ms, debug_scopes, debug_mcp FROM devices
		WHERE state = 'active' AND debug_until_ms > ? ORDER BY name`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DebugSessionRow
	for rows.Next() {
		var r DebugSessionRow
		var scopes string
		if err := rows.Scan(&r.DeviceID, &r.Device, &r.UntilMs, &scopes, &r.MCP); err != nil {
			return nil, err
		}
		r.Scopes = strings.Split(scopes, ",")
		out = append(out, r)
	}
	return out, rows.Err()
}

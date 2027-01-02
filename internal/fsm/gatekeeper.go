package fsm

// The gatekeepers (release 0.60, plan 79, ADR-0105): a machine identity of the base of plan 79 §4.1 that restricts the
// devices of its scope with signed verdicts. This file has the state of a gatekeeper and its operations (§4.7): the
// creation, the settings, the key rotation, the pause, the resume and the revocation. A cause of a gatekeeper is a row
// of device_restrictions (or the computed cause of a new device in a required scope); the view restricted_devices
// adds the causes of all gatekeepers to the consent cause (§4.2, §4.4).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// FeatureGatekeeper is the gate of the gatekeepers (plan 79 §4.2): before it, each operation of a gatekeeper is
// refused, and no gatekeeper exists (so restricted_devices has only the consent cause, as a node of 0.59).
const FeatureGatekeeper = statemodel.FeatureGatekeeper

const featureGatekeeper = FeatureGatekeeper

// EventGatekeeperEnded: the causes of a revoked or expired gatekeeper ended (question 659).
const EventGatekeeperEnded = hookevent.GatekeeperEnded

// The limits and the defaults of the settings of a gatekeeper (plan 79 §4.5, §4.6, §4.7).
const (
	gatekeeperHelpMax      = 200 // characters
	defaultGatekeeperFresh = 24 * time.Hour
	minGatekeeperFresh     = time.Hour
	maxGatekeeperFresh     = 30 * 24 * time.Hour
	defaultGatekeeperGrace = 7 * 24 * time.Hour
	minGatekeeperGrace     = 24 * time.Hour
	maxGatekeeperGrace     = 30 * 24 * time.Hour
	maxGatekeeperJoinGrace = 7 * 24 * time.Hour
	defaultBrakeCount      = 10
	maxBrakeCount          = 100
	maxBrakePercent        = 20
	defaultWindowCount     = 30
	maxWindowCount         = 500
	maxWindowPercent       = 50
	gatekeeperModeVerdict  = "verdict"
	gatekeeperModeRequired = "required"
	gatekeeperScopeGroup   = "group"
	gatekeeperScopeProfile = "profile"
)

// gatekeeperSettings are the settings of a gatekeeper after the defaults (the columns of the table gatekeepers).
type gatekeeperSettings struct {
	scopeKind, scopeID, mode                             string
	freshMs, graceMs, joinGraceMs                        int64
	brakeCount, brakePercent, windowCount, windowPercent int64
	presence                                             bool
	help                                                 string
	expiresMs                                            int64
	destinations                                         []gatekeeperDestination
}

// gatekeeperRow is a gatekeeper of the state.
type gatekeeperRow struct {
	id, name string
	gatekeeperSettings
	revoked, paused, stopped, braked sql.NullInt64
}

// gatekeeperGate refuses an operation of a gatekeeper before the gate gatekeeper/verdicts.
func (c *changeSet) gatekeeperGate(ctx context.Context, what string) error {
	open, err := gateOpen(ctx, c.apply, featureGatekeeper)
	if err != nil {
		return err
	}
	if !open {
		return reject("%s needs the feature %s on all server nodes", what, featureGatekeeper)
	}
	return nil
}

// loadGatekeeper returns the gatekeeper id of the network (a rejection when there is none).
func loadGatekeeper(ctx context.Context, q querier, networkID, id, what string) (*gatekeeperRow, error) {
	g := &gatekeeperRow{id: id}
	var presence int64
	err := q.QueryRowContext(ctx, `SELECT name, scope_kind, scope_id, mode, fresh_ms, grace_ms, join_grace_ms, brake_count,
		brake_percent, window_count, window_percent, presence, help, expires_ms, revoked_ms, paused_ms, required_stopped_ms,
		braked_ms FROM gatekeepers WHERE id = ? AND network_id = ?`, id, networkID).Scan(&g.name, &g.scopeKind, &g.scopeID,
		&g.mode, &g.freshMs, &g.graceMs, &g.joinGraceMs, &g.brakeCount, &g.brakePercent, &g.windowCount, &g.windowPercent,
		&presence, &g.help, &g.expiresMs, &g.revoked, &g.paused, &g.stopped, &g.braked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, reject("%s: no gatekeeper %q", what, id)
	}
	g.presence = presence != 0
	return g, err
}

// settings checks the settings of a CreateGatekeeper or a SetGatekeeper and sets the defaults.
func (c *changeSet) gatekeeperSettings(ctx context.Context, what string, o *raftv1.GatekeeperSettings) (*gatekeeperSettings, error) {
	if o == nil {
		return nil, reject("%s: no settings", what)
	}
	s := &gatekeeperSettings{scopeKind: o.GetScopeKind(), scopeID: o.GetScopeId(), mode: o.GetMode(),
		freshMs: o.GetFreshMs(), graceMs: o.GetGraceMs(), joinGraceMs: o.GetJoinGraceMs(),
		brakeCount: int64(o.GetBrakeCount()), brakePercent: int64(o.GetBrakePercent()),
		windowCount: int64(o.GetWindowCount()), windowPercent: int64(o.GetWindowPercent()),
		presence: o.GetPresence(), help: o.GetHelp(), expiresMs: o.GetExpiresMs()}
	switch s.scopeKind {
	case gatekeeperScopeGroup:
		if err := c.mustExist(ctx, "group", s.scopeID, qGroup); err != nil {
			return nil, prefixed(what, err)
		}
	case gatekeeperScopeProfile:
		if err := c.mustExist(ctx, "profile", s.scopeID, qProfile); err != nil {
			return nil, prefixed(what, err)
		}
	default:
		return nil, reject("%s: the scope is a group or a profile, not %q", what, s.scopeKind)
	}
	if s.mode != gatekeeperModeVerdict && s.mode != gatekeeperModeRequired {
		return nil, reject("%s: the mode is verdict or required, not %q", what, s.mode)
	}
	def := func(v *int64, d int64) {
		if *v == 0 {
			*v = d
		}
	}
	def(&s.freshMs, defaultGatekeeperFresh.Milliseconds())
	def(&s.graceMs, defaultGatekeeperGrace.Milliseconds())
	def(&s.brakeCount, defaultBrakeCount)
	def(&s.windowCount, defaultWindowCount)
	for _, r := range []struct {
		name         string
		v, low, high int64
	}{
		{"the fresh time", s.freshMs, minGatekeeperFresh.Milliseconds(), maxGatekeeperFresh.Milliseconds()},
		{"the grace period", s.graceMs, minGatekeeperGrace.Milliseconds(), maxGatekeeperGrace.Milliseconds()},
		{"the grace period after a join", s.joinGraceMs, 0, maxGatekeeperJoinGrace.Milliseconds()},
		{"the count of the brake of one hour", s.brakeCount, 1, maxBrakeCount},
		{"the percent of the brake of one hour", s.brakePercent, 0, maxBrakePercent},
		{"the count of the brake of 72 hours", s.windowCount, 1, maxWindowCount},
		{"the percent of the brake of 72 hours", s.windowPercent, 0, maxWindowPercent},
	} {
		if r.v < r.low || r.v > r.high {
			return nil, reject("%s: %s %d is not in %d to %d", what, r.name, r.v, r.low, r.high)
		}
	}
	if s.help != "" && (!utf8.ValidString(s.help) || utf8.RuneCountInString(s.help) > gatekeeperHelpMax ||
		textsafe.Has(s.help) || strings.ContainsAny(s.help, "\r\n\t")) {
		return nil, reject("%s: the help text is plain text of one line, at most %d characters", what, gatekeeperHelpMax)
	}
	if err := machineCheck(what, machine.CheckExpiry(s.expiresMs, c.now)); err != nil {
		return nil, err
	}
	dests, err := c.gatekeeperDestinations(ctx, what, o.GetDestinations()) // §4.8
	if err != nil {
		return nil, err
	}
	s.destinations = dests
	return s, nil
}

// createGatekeeper is operation 124 (critical; an owner as the author or an approver).
func (c *changeSet) createGatekeeper(ctx context.Context, o *raftv1.CreateGatekeeper) error {
	const what = "CreateGatekeeper"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if c.proposer {
		return reject("%s: a proposer can not make a gatekeeper", what)
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	if !ids.Valid(ids.Gatekeeper, o.GetId()) {
		return reject("%s: gatekeeper ID %q", what, o.GetId())
	}
	if err := machineCheck(what, machine.CheckName(o.GetName()), machine.CheckKey(o.GetPublicKey())); err != nil {
		return err
	}
	s, err := c.gatekeeperSettings(ctx, what, o.GetSettings())
	if err != nil {
		return err
	}
	if err := machineCheck(what, machine.CheckUnused(ctx, c.tx, o.GetPublicKey(), o.GetId())); err != nil {
		return err
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM gatekeepers WHERE network_id = ? AND name = ?`, c.net.id,
		o.GetName()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("%s: the name %s is in use (also by a revoked gatekeeper)", what, o.GetName())
	}
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM gatekeepers WHERE network_id = ? AND revoked_ms IS NULL`,
		c.net.id).Scan(&n); err != nil {
		return err
	}
	if n >= machine.MaxGatekeepers {
		return reject("%s: at most %d gatekeepers (revoke one first)", what, machine.MaxGatekeepers)
	}
	if err := c.exec(ctx, `INSERT INTO gatekeepers (id, network_id, name, public_key, key_id, scope_kind, scope_id, mode,
		fresh_ms, grace_ms, join_grace_ms, brake_count, brake_percent, window_count, window_percent, presence, help,
		created_by, created_ms, expires_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.GetId(), c.net.id, o.GetName(), o.GetPublicKey(), machine.KeyID(o.GetPublicKey()), s.scopeKind, s.scopeID,
		s.mode, s.freshMs, s.graceMs, s.joinGraceMs, s.brakeCount, s.brakePercent, s.windowCount, s.windowPercent,
		boolInt(s.presence), s.help, c.author, c.now, s.expiresMs); err != nil {
		return err
	}
	if err := c.writeDestinations(ctx, o.GetId(), s.destinations); err != nil {
		return err
	}
	if s.mode == gatekeeperModeRequired {
		return c.startRequired(ctx, o.GetId())
	}
	return nil
}

// startRequired is the start of the mode required (at the creation, the switch and the resume, §4.6): a row pending for
// each device of the scope without a row, and required_from_ms, the earliest start of each deadline (the view
// gatekeeper_deadlines; an old ok also starts again, S-669). So the start restricts nobody at once; the step gives the
// notice and the grace period.
func (c *changeSet) startRequired(ctx context.Context, id string) error {
	if err := c.exec(ctx, `UPDATE gatekeepers SET required_from_ms = ? WHERE id = ?`, c.now, id); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT OR IGNORE INTO gatekeeper_verdicts (gatekeeper_id, device_id, state, reason, text, time_ms,
		end_ms, result, changed_ms) SELECT ?1, device_id, 'pending', '', '', ?2, 0, '', ?2 FROM gatekeeper_scope
		WHERE gatekeeper_id = ?1`, id, c.now)
}

// setGatekeeper is operation 125: the class by the effect (setGatekeeperRisk).
func (c *changeSet) setGatekeeper(ctx context.Context, o *raftv1.SetGatekeeper) error {
	const what = "SetGatekeeper"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	s, err := c.gatekeeperSettings(ctx, what, o.GetSettings())
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE gatekeepers SET scope_kind = ?, scope_id = ?, mode = ?, fresh_ms = ?, grace_ms = ?,
		join_grace_ms = ?, brake_count = ?, brake_percent = ?, window_count = ?, window_percent = ?, presence = ?, help = ?,
		expires_ms = ?, expiry_alert_ms = CASE WHEN expires_ms = ? THEN expiry_alert_ms END WHERE id = ?`, s.scopeKind,
		s.scopeID, s.mode, s.freshMs, s.graceMs, s.joinGraceMs, s.brakeCount, s.brakePercent, s.windowCount,
		s.windowPercent, boolInt(s.presence), s.help, s.expiresMs, s.expiresMs, g.id); err != nil {
		return err
	}
	if err := c.writeDestinations(ctx, g.id, s.destinations); err != nil {
		return err
	}
	switch {
	case g.mode != gatekeeperModeRequired && s.mode == gatekeeperModeRequired:
		if err := c.startRequired(ctx, g.id); err != nil {
			return err
		}
		return c.startWaiting(ctx, g.id, what) // S-668
	case g.mode == gatekeeperModeRequired && s.mode != gatekeeperModeRequired: // the pending rows go with the mode
		if err := c.exec(ctx, `UPDATE gatekeepers SET required_from_ms = NULL, required_stopped_ms = NULL WHERE id = ?`,
			g.id); err != nil {
			return err
		}
		return c.exec(ctx, `DELETE FROM gatekeeper_verdicts WHERE gatekeeper_id = ? AND state = 'pending'`, g.id)
	}
	return nil
}

// liveGatekeeper returns the gatekeeper of the network that is not revoked.
func (c *changeSet) liveGatekeeper(ctx context.Context, id, what string) (*gatekeeperRow, error) {
	g, err := loadGatekeeper(ctx, c.tx, c.net.id, id, what)
	if err != nil {
		return nil, err
	}
	if g.revoked.Valid {
		return nil, reject("%s: gatekeeper %s is revoked", what, g.name)
	}
	return g, nil
}

// rotateGatekeeperKey is operation 126 (critical; an owner): the old key is refused at once; the causes and
// the verdicts stay. The time of the last batch becomes the time of the state: no batch of the new key is older, and the
// rotation repairs a time that is ahead (S-666).
func (c *changeSet) rotateGatekeeperKey(ctx context.Context, o *raftv1.RotateGatekeeperKey) error {
	const what = "RotateGatekeeperKey"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	if err := machineCheck(what, machine.CheckKey(o.GetPublicKey())); err != nil {
		return err
	}
	if err := machineCheck(what, machine.CheckUnused(ctx, c.tx, o.GetPublicKey(), "")); err != nil {
		return err
	}
	now, err := StateTime(ctx, c.tx)
	if err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE gatekeepers SET public_key = ?, key_id = ?, last_time_ms = ? WHERE id = ?`, o.GetPublicKey(),
		machine.KeyID(o.GetPublicKey()), now, g.id)
}

// pauseGatekeeper is operation 127: no new cause; the existing causes stay (question 669).
func (c *changeSet) pauseGatekeeper(ctx context.Context, o *raftv1.PauseGatekeeper) error {
	const what = "PauseGatekeeper"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	if g.paused.Valid {
		return reject("%s: gatekeeper %s is paused already", what, g.name)
	}
	return c.exec(ctx, `UPDATE gatekeepers SET paused_ms = ? WHERE id = ?`, c.now, g.id)
}

// resumeGatekeeper is operation 128 (high): the end of a pause and of a stop of the mode required. The mode required
// starts again (§4.6): a long pause does not restrict the whole scope at once.
func (c *changeSet) resumeGatekeeper(ctx context.Context, o *raftv1.ResumeGatekeeper) error {
	const what = "ResumeGatekeeper"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	if !g.paused.Valid && !g.stopped.Valid {
		return reject("%s: gatekeeper %s is not paused and its mode required is not stopped", what, g.name)
	}
	if err := c.exec(ctx, `UPDATE gatekeepers SET paused_ms = NULL, required_stopped_ms = NULL WHERE id = ?`, g.id); err != nil {
		return err
	}
	if g.mode == gatekeeperModeRequired {
		if err := c.startRequired(ctx, g.id); err != nil {
			return err
		}
	}
	return c.startWaiting(ctx, g.id, what) // §4.3: the recorded restrict entries of the pause, through the brake
}

// revokeGatekeeper is operation 129: the key is refused at once, and the causes of the gatekeeper end with the alert
// alert.gatekeeper_ended (question 659).
func (c *changeSet) revokeGatekeeper(ctx context.Context, o *raftv1.RevokeGatekeeper) error {
	const what = "RevokeGatekeeper"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	before, err := gatekeeperRestricted(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE gatekeepers SET revoked_ms = ? WHERE id = ?`, c.now, g.id); err != nil {
		return err
	}
	return endGatekeeper(ctx, c.apply, c.net.id, g, before, c.now)
}

// endGatekeeper ends the causes of a revoked (or expired) gatekeeper: its rows of device_restrictions,
// gatekeeper_held, gatekeeper_restricts and gatekeeper_join_grace go, and alert.gatekeeper_ended names the devices
// whose restriction ended (before: gatekeeperRestricted before the end; also the computed causes of a required scope).
// The caller set revoked_ms (the view gatekeeper_scope has only the other gatekeepers).
func endGatekeeper(ctx context.Context, a *apply, networkID string, g *gatekeeperRow, before []string, now int64) error {
	for _, t := range []string{"device_restrictions", "gatekeeper_held", "gatekeeper_restricts", "gatekeeper_join_grace"} {
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE gatekeeper_id = ?`, g.id); err != nil {
			return err
		}
	}
	after, err := gatekeeperRestricted(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	objects := []WebhookObject{{Type: "gatekeeper", ID: g.id, Name: g.name, Verified: true}}
	for _, d := range before {
		if slices.Contains(after, d) {
			continue
		}
		var name string
		if err := a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, d).Scan(&name); err != nil {
			return err
		}
		objects = append(objects, WebhookObject{Type: "device", ID: d, Name: name, Verified: true})
	}
	return webhookEvent(ctx, a, networkID, EventGatekeeperEnded, now, "", objects...)
}

// gatekeeperActive reports whether the gatekeeper has an active cause (the view gatekeeper_causes) or the mode required:
// the pause and the revocation are high then (question 663).
func gatekeeperActive(ctx context.Context, q querier, id string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeepers WHERE id = ?1 AND mode = 'required')
		OR EXISTS (SELECT 1 FROM gatekeeper_causes WHERE gatekeeper_id = ?1)`, id).Scan(&on)
	return on, err
}

// setGatekeeperRisk is the class of a SetGatekeeper by its effect (plan 79 §4.7): critical for more power (another
// scope, a weaker brake, the presence on, a new destination, a later expiry, the mode required on, a longer grace period
// after a join). A change that ends or can end restrictions, or holds the new ones, has the class of the operation with
// the same effect (S-665, S-667): high when the gatekeeper has an active cause or the mode required, as the revocation (an
// earlier expiry) and the pause (the mode required off, a lower limit of the brake; in the mode required a longer fresh
// time or grace period). Else medium. q is the state before the operation; without the gatekeeper: critical.
func setGatekeeperRisk(ctx context.Context, q querier, networkID string, o *raftv1.SetGatekeeper) Risk {
	if q == nil {
		return RiskCritical
	}
	g, err := loadGatekeeper(ctx, q, networkID, o.GetGatekeeperId(), "SetGatekeeper")
	if err != nil {
		return RiskCritical
	}
	n := o.GetSettings()
	orDefault := func(v, d int64) int64 {
		if v == 0 {
			return d
		}
		return v
	}
	if n.GetScopeKind() != g.scopeKind || n.GetScopeId() != g.scopeID ||
		orDefault(int64(n.GetBrakeCount()), defaultBrakeCount) > g.brakeCount ||
		int64(n.GetBrakePercent()) > g.brakePercent ||
		orDefault(int64(n.GetWindowCount()), defaultWindowCount) > g.windowCount ||
		int64(n.GetWindowPercent()) > g.windowPercent ||
		(n.GetPresence() && !g.presence) || moreDestinations(ctx, q, g.id, n.GetDestinations()) ||
		n.GetExpiresMs() > g.expiresMs ||
		(n.GetMode() == gatekeeperModeRequired && g.mode != gatekeeperModeRequired) ||
		n.GetJoinGraceMs() > g.joinGraceMs {
		return RiskCritical
	}
	ends := n.GetExpiresMs() < g.expiresMs ||
		(n.GetMode() != gatekeeperModeRequired && g.mode == gatekeeperModeRequired) ||
		orDefault(int64(n.GetBrakeCount()), defaultBrakeCount) < g.brakeCount ||
		int64(n.GetBrakePercent()) < g.brakePercent ||
		orDefault(int64(n.GetWindowCount()), defaultWindowCount) < g.windowCount ||
		int64(n.GetWindowPercent()) < g.windowPercent ||
		(g.mode == gatekeeperModeRequired && (orDefault(n.GetFreshMs(), defaultGatekeeperFresh.Milliseconds()) > g.freshMs ||
			orDefault(n.GetGraceMs(), defaultGatekeeperGrace.Milliseconds()) > g.graceMs))
	if ends {
		if on, err := gatekeeperActive(ctx, q, g.id); err != nil || on {
			return RiskHigh
		}
	}
	return RiskMedium
}

// gatekeeperOwnerNeeded reports whether the change set needs an owner as the author or an approver (plan 79 §4.7,
// G-10): the creation of a gatekeeper, the rotation of its key, each larger power, and an apply of held entries over
// the limit of 72 hours (§4.5). It reads the state before the change (now: the time of the change set); the rule
// applies also with one owner (in addition to the owner rule of plan 44).
func gatekeeperOwnerNeeded(ctx context.Context, q querier, networkID string, ops []*raftv1.Operation, now int64) bool {
	for _, op := range ops {
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_CreateGatekeeper, *raftv1.Operation_RotateGatekeeperKey:
			return true
		case *raftv1.Operation_SetGatekeeper:
			if setGatekeeperRisk(ctx, q, networkID, v.SetGatekeeper) == RiskCritical {
				return true
			}
		case *raftv1.Operation_DecideGatekeeperHold: // §4.5: an apply over the limit of 72 hours
			if v.DecideGatekeeperHold.GetApply() && heldOverWindow(ctx, q, networkID,
				v.DecideGatekeeperHold.GetGatekeeperId(), now) {
				return true
			}
		}
	}
	return false
}

// activeOwnerAmong refuses a change set of version 1 that needs an owner (gatekeeperOwnerNeeded) when no approver (the
// author approves too) is an active owner.
func activeOwnerAmong(ctx context.Context, a *apply, users []string) error {
	for _, u := range users {
		var ok bool
		if err := a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users u JOIN user_roles r ON r.user_id = u.id
			WHERE u.id = ? AND u.state = 'active' AND r.role = 'owner')`, u).Scan(&ok); err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return reject("%s", gatekeeperOwnerWarning)
}

// gatekeeperOwnerWarning is the text of the review for gatekeeperOwnerNeeded.
const gatekeeperOwnerWarning = "a gatekeeper: an owner must be the author or an approver of this change set"

// refuseInScope refuses a role that carries traffic for other hosts (a gateway, an exit node, the host of a WireGuard
// bridge) for a device in the scope of a gatekeeper (ADR-0105 item 2): the state machine refuses the role, and the
// view gatekeeper_scope leaves out such a device that entered a scope later.
func (c *changeSet) refuseInScope(ctx context.Context, what, deviceID string) error {
	names, err := column(ctx, c.tx, `SELECT g.name FROM gatekeeper_members m JOIN gatekeepers g ON g.id = m.gatekeeper_id
		WHERE m.device_id = ? ORDER BY g.name`, deviceID)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return reject("%s: the device %s is in the scope of the gatekeeper %s: a device in a scope does not carry traffic "+
			"for other hosts (carries-traffic)", what, deviceID, strings.Join(names, ", "))
	}
	return nil
}

// gatekeeperCauses returns the causes of the gatekeepers of the network ("<gatekeeper> <device>"), the rows in the scope
// and the computed causes (the view gatekeeper_causes).
func gatekeeperCauses(ctx context.Context, q querier, networkID string) (map[string]bool, error) {
	rows, err := column(ctx, q, `SELECT c.gatekeeper_id || ' ' || c.device_id FROM gatekeeper_causes c
		JOIN gatekeepers g ON g.id = c.gatekeeper_id WHERE g.network_id = ?`, networkID)
	out := map[string]bool{}
	for _, r := range rows {
		out[r] = true
	}
	return out, err
}

// gatekeeperState is the state of the causes before the operations of a change set (gatekeeperBefore).
type gatekeeperState struct {
	causes     map[string]bool // gatekeeperCauses
	restricted []string        // gatekeeperRestricted
	own        map[string]bool // the devices of the author
}

// gatekeeperLeaves returns the devices that had a cause before and are not in the scope of its gatekeeper any more (the
// row stays until the step, but the view ignores it), and whether one of them is a device of the author (S-667). A
// revoked gatekeeper and a revoked device do not count: the revocation has its own class, and the device has no access.
func (c *changeSet) gatekeeperLeaves(ctx context.Context, before *gatekeeperState) (left []string, own bool, err error) {
	if len(before.causes) == 0 {
		return nil, false, nil
	}
	after, err := gatekeeperCauses(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, false, err
	}
	for k := range before.causes {
		if after[k] {
			continue
		}
		gk, dev, _ := strings.Cut(k, " ")
		var out bool
		if err := c.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeepers WHERE id = ?1 AND revoked_ms IS NULL)
			AND EXISTS (SELECT 1 FROM devices WHERE id = ?2 AND state <> 'revoked')
			AND NOT EXISTS (SELECT 1 FROM gatekeeper_scope WHERE gatekeeper_id = ?1 AND device_id = ?2)`, gk, dev).
			Scan(&out); err != nil {
			return nil, false, err
		}
		if out {
			left = append(left, dev)
			own = own || before.own[dev]
		}
	}
	slices.Sort(left)
	return slices.Compact(left), own, nil
}

// leaveOwnWarning is the text of the review when a restricted device of the author leaves the scope: it ends the
// restriction as an exemption, so it has the same rule (S-667).
const leaveOwnWarning = "a restricted device of the author leaves the scope of its gatekeeper: an approver who is not " +
	"the author is necessary"

// gatekeeperReview is the review of the causes of the gatekeepers (plan 79 §4.4, G-04): a change set that takes a
// device with a cause (also the computed cause) out of the scope of its gatekeeper (a group, a profile, the owner, a
// role) has at least the class high, and the review names the devices; a device of the author needs another approver
// (own). The review also names the devices that the change set restricts.
func (c *changeSet) gatekeeperReview(ctx context.Context, before *gatekeeperState, ops []*raftv1.Operation) (risk Risk,
	own bool, _ []string, _ error) {
	var warnings []string
	for _, op := range ops { // G-08: a device in the cause can not reach the other system if it is only in the overlay
		s := op.GetCreateGatekeeper().GetSettings()
		if s == nil {
			s = op.GetSetGatekeeper().GetSettings()
		}
		if s.GetMode() == gatekeeperModeRequired && len(s.GetDestinations()) == 0 {
			warnings = append(warnings, "a gatekeeper in the mode required has no destination for the repair: a "+
				"restricted device reaches only the server nodes, not the other system in the overlay")
		}
	}
	if on, err := c.gatekeepersOn(ctx); err != nil || !on {
		return RiskLow, false, warnings, err
	}
	left, own, err := c.gatekeeperLeaves(ctx, before)
	if err != nil {
		return RiskLow, false, nil, err
	}
	if len(left) > 0 {
		risk = RiskHigh
		warnings = append(warnings, fmt.Sprintf("a gatekeeper: %d devices leave the scope of their gatekeeper and lose "+
			"its restriction: %s", len(left), strings.Join(c.deviceNames(ctx, left), ", ")))
	}
	if own {
		warnings = append(warnings, leaveOwnWarning)
	}
	now, err := gatekeeperRestricted(ctx, c.tx, c.net.id)
	if err != nil {
		return RiskLow, false, nil, err
	}
	var added []string
	for _, d := range now {
		if !slices.Contains(before.restricted, d) {
			added = append(added, d)
		}
	}
	if len(added) > 0 {
		warnings = append(warnings, fmt.Sprintf("a gatekeeper: %d devices become restricted: %s", len(added),
			strings.Join(c.deviceNames(ctx, added), ", ")))
	}
	return risk, own, warnings, nil
}

// gatekeeperBefore returns the causes of the gatekeepers, the devices that they restrict and the devices of the author
// before the operations (empty without a gatekeeper).
func (c *changeSet) gatekeeperBefore(ctx context.Context) (*gatekeeperState, error) {
	b := &gatekeeperState{own: map[string]bool{}}
	on, err := c.gatekeepersOn(ctx)
	if err != nil || !on {
		return b, err
	}
	if b.causes, err = gatekeeperCauses(ctx, c.tx, c.net.id); err != nil {
		return nil, err
	}
	if b.restricted, err = gatekeeperRestricted(ctx, c.tx, c.net.id); err != nil {
		return nil, err
	}
	own, err := column(ctx, c.tx, `SELECT id FROM devices WHERE owner_user_id = ?`, c.author)
	for _, d := range own {
		b.own[d] = true
	}
	return b, err
}

// gatekeeperRestricted returns the devices of the network that a gatekeeper restricts and the consent gate does not.
func gatekeeperRestricted(ctx context.Context, q querier, networkID string) ([]string, error) {
	return column(ctx, q, `SELECT d.id FROM restricted_devices r JOIN devices d ON d.id = r.device_id
		WHERE d.network_id = ? AND d.consent_restricted_ms IS NULL ORDER BY d.id`, networkID)
}

// deviceNames returns the names of the devices (at most 20, then the count of the others).
func (c *changeSet) deviceNames(ctx context.Context, list []string) []string {
	var out []string
	for i, id := range list {
		if i == 20 {
			out = append(out, fmt.Sprintf("and %d more", len(list)-20))
			break
		}
		var name string
		if err := c.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, id).Scan(&name); err != nil {
			name = id
		}
		out = append(out, name)
	}
	return out
}

// hasGatekeepers reports whether the network has a gatekeeper (also a revoked one): else the review skips the
// queries of the causes.
// gatekeepersOn reports whether the review must look at the gatekeepers: the gate is open (before it, the network has no
// gatekeeper, and a node of an older release has not the tables) and the network has a gatekeeper.
func (c *changeSet) gatekeepersOn(ctx context.Context) (bool, error) {
	if open, err := gateOpen(ctx, c.apply, featureGatekeeper); err != nil || !open {
		return false, err
	}
	return hasGatekeepers(ctx, c.tx, c.net.id)
}

func hasGatekeepers(ctx context.Context, q querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeepers WHERE network_id = ?)`, networkID).Scan(&on)
	return on, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

package fsm

// The brake, the mode required, the exemption and the alerts of a gatekeeper (release 0.60, plan 79 §4.5 to §4.7,
// ADR-0105 items 5 to 7). The brake counts the new causes of a gatekeeper in gatekeeper_restricts with the time of the
// state: over the limit of one hour, the limit of 72 hours or the limit of the network, each new cause of the
// gatekeeper goes into gatekeeper_held until a person applies or drops the held entries (DecideGatekeeperHold). A
// brake because of a missing verdict also stops the mode required until ResumeGatekeeper. The hourly step gives the
// alerts before the expiry and during a pause, ends an expired gatekeeper, and writes the cause missing of a device of
// a required scope without a fresh ok after the grace period. An exemption holds all gatekeeper causes of a device.

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The webhook events of the brake, the expiry, the pause and the exemption (plan 79 §4.10).
const (
	EventGatekeeperBrake             = hookevent.GatekeeperBrake
	EventGatekeeperExpiring          = hookevent.GatekeeperExpiring
	EventGatekeeperPaused            = hookevent.GatekeeperPaused
	EventGatekeeperExemptionRepeated = hookevent.GatekeeperExemptionRepeated
)

// The limits of the brake (§4.5, questions 665 and 672) and the times of the step (§4.6, §4.7).
const (
	brakeHourMs        = 3600_000
	brakeWindowMs      = 72 * 3600_000
	maxBrakeWindow     = 500  // the limit of 72 hours of one gatekeeper is never larger
	networkBrakeLimit  = 1000 // the causes of all gatekeepers of a network in 72 hours
	expiryAlertFirstMs = 30 * 86400_000
	expiryAlertLastMs  = 7 * 86400_000
	pauseAlertMs       = 86400_000
	defaultExemptionMs = 24 * 3600_000
	maxExemptionMs     = 7 * 86400_000
	exemptionMemoryMs  = 30 * 86400_000 // an ended exemption stays this long: a second exemption in it is an alert
	exemptionReasonMax = 200
)

// The audit actions of the state machine for the brake and the step (plan 79 §4.10).
const (
	auditGatekeeperBrake   = "gatekeeper.brake"            // the brake holds the new causes
	auditGatekeeperStopped = "gatekeeper.required_stopped" // a brake by a missing verdict stopped the mode required
	auditGatekeeperExpired = "gatekeeper.expired"          // the gatekeeper expired: its causes ended
)

// brakeLimits returns the limit of one hour and the limit of 72 hours of the gatekeeper for the scope size (§4.5).
// L72 is at least 1 (a scope of one device) and at most half of the scope and 500.
func brakeLimits(g *gatekeeperRow, scope int64) (hour, window int64) {
	hour = max(g.brakeCount, g.brakePercent*scope/100)
	window = min(maxBrakeWindow, max(1, scope/2), max(g.windowCount, g.windowPercent*scope/100))
	return hour, window
}

// brakeCounts are the counts of the brake of a gatekeeper: the new causes in the last hour and in 72 hours, the new
// causes of all gatekeepers of the network in 72 hours, and the size of the scope.
type brakeCounts struct{ hour, window, network, scope int64 }

func gatekeeperBrakeCounts(ctx context.Context, q querier, networkID, gk string, now int64) (brakeCounts, error) {
	var c brakeCounts
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM gatekeeper_restricts WHERE gatekeeper_id = ?1 AND at_ms > ?3),
		(SELECT count(*) FROM gatekeeper_restricts WHERE gatekeeper_id = ?1 AND at_ms > ?4),
		(SELECT count(*) FROM gatekeeper_restricts r JOIN gatekeepers g ON g.id = r.gatekeeper_id
			WHERE g.network_id = ?2 AND r.at_ms > ?4),
		(SELECT count(*) FROM gatekeeper_scope WHERE gatekeeper_id = ?1)`, gk, networkID, now-brakeHourMs,
		now-brakeWindowMs).Scan(&c.hour, &c.window, &c.network, &c.scope)
	return c, err
}

// brakeHolds reports whether the brake holds a new cause of the gatekeeper now (§4.5): the brake is on, or a count is
// at its limit. The rows older than 72 hours go first.
func (r *verdictRun) brakeHolds(ctx context.Context) (bool, error) {
	if r.g.braked.Valid {
		return true, nil
	}
	if _, err := r.exec(ctx, `DELETE FROM gatekeeper_restricts WHERE at_ms <= ? AND gatekeeper_id IN
		(SELECT id FROM gatekeepers WHERE network_id = ?)`, r.now-brakeWindowMs, r.net); err != nil {
		return false, err
	}
	c, err := gatekeeperBrakeCounts(ctx, r.a.tx, r.net, r.g.id, r.now)
	if err != nil {
		return false, err
	}
	hour, window := brakeLimits(r.g, c.scope)
	return c.hour >= hour || c.window >= window || c.network >= networkBrakeLimit, nil
}

// hold puts the new cause into gatekeeper_held. The first held cause sets the brake, with the audit line and the event
// alert.gatekeeper_brake (one time until the decision); a held missing verdict stops the mode required (G-08).
func (r *verdictRun) hold(ctx context.Context, dev, cause, reason, text string, end int64) error {
	if cause == causeMissing {
		reason, text, end = "", "", 0 // the marker of a missing verdict: a restrict always has a reason
	}
	if _, err := r.exec(ctx, `INSERT OR REPLACE INTO gatekeeper_held (gatekeeper_id, device_id, held_ms, reason, text,
		end_ms) VALUES (?, ?, ?, ?, ?, ?)`, r.g.id, dev, r.now, reason, text, end); err != nil {
		return err
	}
	if cause == causeMissing && !r.g.stopped.Valid {
		if _, err := r.exec(ctx, `UPDATE gatekeepers SET required_stopped_ms = ? WHERE id = ?`, r.now, r.g.id); err != nil {
			return err
		}
		r.g.stopped.Int64, r.g.stopped.Valid = r.now, true
		if err := stateAudit(ctx, r.a, r.net, r.now, r.g.id, auditGatekeeperStopped, r.g.id, map[string]any{
			"kind": "gatekeeper", "gatekeeper": r.g.name}); err != nil {
			return err
		}
	}
	if r.g.braked.Valid {
		return nil
	}
	if _, err := r.exec(ctx, `UPDATE gatekeepers SET braked_ms = ? WHERE id = ?`, r.now, r.g.id); err != nil {
		return err
	}
	r.g.braked.Int64, r.g.braked.Valid = r.now, true
	c, err := gatekeeperBrakeCounts(ctx, r.a.tx, r.net, r.g.id, r.now)
	if err != nil {
		return err
	}
	hour, window := brakeLimits(r.g, c.scope)
	if err := stateAudit(ctx, r.a, r.net, r.now, r.g.id, auditGatekeeperBrake, r.g.id, map[string]any{
		"kind": "gatekeeper", "gatekeeper": r.g.name, "hour": c.hour, "hour_limit": hour, "window": c.window,
		"window_limit": window, "network": c.network, "network_limit": networkBrakeLimit}); err != nil {
		return err
	}
	var name string
	_ = r.a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, dev).Scan(&name)
	return webhookEvent(ctx, r.a, r.net, EventGatekeeperBrake, r.now, "",
		WebhookObject{Type: "gatekeeper", ID: r.g.id, Name: r.g.name, Verified: true},
		WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
}

// alerts gives the alerts of the step (§4.6): alert.gatekeeper_expiring 30 and 7 days before the expiry (the last
// alert in expiry_alert_ms), and alert.gatekeeper_paused one time for each full day of a pause (last: the step before).
func (r *verdictRun) alerts(ctx context.Context, last int64) error {
	gk := WebhookObject{Type: "gatekeeper", ID: r.g.id, Name: r.g.name, Verified: true}
	var alerted int64
	if err := r.a.tx.QueryRowContext(ctx, `SELECT coalesce(expiry_alert_ms, 0) FROM gatekeepers WHERE id = ?`, r.g.id).
		Scan(&alerted); err != nil {
		return err
	}
	due := int64(0)
	switch {
	case r.now >= r.g.expiresMs-expiryAlertLastMs && alerted < r.g.expiresMs-expiryAlertLastMs:
		due = expiryAlertLastMs
	case r.now >= r.g.expiresMs-expiryAlertFirstMs && alerted < r.g.expiresMs-expiryAlertFirstMs:
		due = expiryAlertFirstMs
	}
	if due > 0 {
		if _, err := r.exec(ctx, `UPDATE gatekeepers SET expiry_alert_ms = ? WHERE id = ?`, r.now, r.g.id); err != nil {
			return err
		}
		if err := webhookEvent(ctx, r.a, r.net, EventGatekeeperExpiring, r.now, "", gk); err != nil {
			return err
		}
	}
	if !r.g.paused.Valid {
		return nil
	}
	days := (r.now - r.g.paused.Int64) / pauseAlertMs
	before := int64(0)
	if last > r.g.paused.Int64 {
		before = (last - r.g.paused.Int64) / pauseAlertMs
	}
	if days < 1 || days <= before {
		return nil
	}
	return webhookEvent(ctx, r.a, r.net, EventGatekeeperPaused, r.now, "", gk)
}

// leftScope deletes the causes and the held entries of the devices that left the scope of the gatekeeper (§4.4,
// G-04), with an audit line and the event gatekeeper.released for each cause.
func (r *verdictRun) leftScope(ctx context.Context) error {
	gone, err := column(ctx, r.a.tx, `SELECT device_id FROM device_restrictions WHERE gatekeeper_id = ?1 AND device_id
		NOT IN (SELECT device_id FROM gatekeeper_scope WHERE gatekeeper_id = ?1) ORDER BY device_id`, r.g.id)
	if err != nil {
		return err
	}
	for _, dev := range gone {
		if _, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, dev,
			r.g.id); err != nil {
			return err
		}
		var name string
		_ = r.a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, dev).Scan(&name)
		r.released = append(r.released, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		if err := r.audit(ctx, auditGatekeeperReleased, dev, "", "", machine.VerdictOutsideScope); err != nil {
			return err
		}
	}
	_, err = r.exec(ctx, `DELETE FROM gatekeeper_held WHERE gatekeeper_id = ?1 AND device_id NOT IN
		(SELECT device_id FROM gatekeeper_scope WHERE gatekeeper_id = ?1)`, r.g.id)
	return err
}

// requiredStep is the mode required in the step (§4.6): a device of the scope whose last ok (or the start of the mode,
// pending) is older than the fresh time plus the grace period gets the cause missing, through the rule of the last
// active owner and the brake. A brake by a missing verdict stops the mode required, so the rest waits.
func (r *verdictRun) requiredStep(ctx context.Context) error {
	rows, err := r.a.tx.QueryContext(ctx, `SELECT v.device_id, d.name FROM gatekeeper_verdicts v
		JOIN gatekeeper_scope s ON s.gatekeeper_id = v.gatekeeper_id AND s.device_id = v.device_id
		JOIN devices d ON d.id = v.device_id
		WHERE v.gatekeeper_id = ?1 AND v.state IN ('ok', 'pending') AND v.time_ms <= ?2
			AND NOT EXISTS (SELECT 1 FROM device_restrictions x WHERE x.gatekeeper_id = ?1 AND x.device_id = v.device_id)
			AND NOT EXISTS (SELECT 1 FROM gatekeeper_held x WHERE x.gatekeeper_id = ?1 AND x.device_id = v.device_id)
		ORDER BY v.device_id`, r.g.id, r.now-r.g.freshMs-r.g.graceMs)
	if err != nil {
		return err
	}
	var devs, names []string
	for rows.Next() {
		var dev, name string
		if err := rows.Scan(&dev, &name); err != nil {
			rows.Close()
			return err
		}
		devs, names = append(devs, dev), append(names, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for i, dev := range devs {
		if r.g.stopped.Valid {
			return nil // a brake by a missing verdict stopped the mode required
		}
		result, action, err := r.startCause(ctx, dev, causeMissing, "", "", 0)
		if err != nil {
			return err
		}
		if action == "" {
			continue
		}
		r.restricted = append(r.restricted, WebhookObject{Type: "device", ID: dev, Name: names[i], Verified: true})
		if err := r.audit(ctx, action, dev, causeMissing, "", result); err != nil {
			return err
		}
	}
	return nil
}

// expireGatekeeper ends an expired gatekeeper in the step as a revocation (§4.7, question 659): revoked_ms is the time
// of the step, its causes end, and alert.gatekeeper_ended names the devices.
func expireGatekeeper(ctx context.Context, a *apply, networkID string, g *gatekeeperRow, now int64) error {
	before, err := gatekeeperRestricted(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE gatekeepers SET revoked_ms = ? WHERE id = ?`, now, g.id); err != nil {
		return err
	}
	if err := stateAudit(ctx, a, networkID, now, g.id, auditGatekeeperExpired, g.id, map[string]any{"kind": "gatekeeper",
		"gatekeeper": g.name, "expires_ms": g.expiresMs}); err != nil {
		return err
	}
	return endGatekeeper(ctx, a, networkID, g, before, now)
}

// heldEntry is an entry of gatekeeper_held.
type heldEntry struct {
	dev, reason, text string
	end               int64
}

func gatekeeperHeld(ctx context.Context, q querier, gk string) ([]heldEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT device_id, reason, text, end_ms FROM gatekeeper_held WHERE gatekeeper_id = ?
		ORDER BY held_ms, device_id`, gk)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []heldEntry
	for rows.Next() {
		var h heldEntry
		if err := rows.Scan(&h.dev, &h.reason, &h.text, &h.end); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// decideGatekeeperHold is operation 131 (§4.5): apply (high; over the limit of 72 hours an owner as the author or an
// approver) makes the causes of the held entries; drop (low) deletes them. Both end the brake. The stop of the mode
// required stays until ResumeGatekeeper.
func (c *changeSet) decideGatekeeperHold(ctx context.Context, o *raftv1.DecideGatekeeperHold) error {
	const what = "DecideGatekeeperHold"
	if err := c.require(rolesApprover, what); err != nil {
		return err
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	g, err := c.liveGatekeeper(ctx, o.GetGatekeeperId(), what)
	if err != nil {
		return err
	}
	held, err := gatekeeperHeld(ctx, c.tx, g.id)
	if err != nil {
		return err
	}
	if len(held) == 0 && !g.braked.Valid {
		return reject("%s: the gatekeeper %s has no brake and no held entries", what, g.name)
	}
	r := &verdictRun{a: c.apply, net: c.net.id, g: g, now: c.now}
	for _, h := range held {
		if o.GetApply() {
			if err := r.applyHeld(ctx, h); err != nil {
				return err
			}
		} else if err := c.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
			AND device_id = ? AND state = 'restrict' AND result = ?`, machine.VerdictDropped, c.now, g.id, h.dev,
			machine.VerdictHeld); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `DELETE FROM gatekeeper_held WHERE gatekeeper_id = ?`, g.id); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE gatekeepers SET braked_ms = NULL WHERE id = ?`, g.id); err != nil {
		return err
	}
	return r.events(ctx)
}

// applyHeld makes the cause of a held entry: not for a device outside the scope, after the end of its verdict, or
// for the last free device of the active owners (the result last-owner: the step tries again). An existing row (the
// cause missing of a new device) becomes the verdict. The cause is counted by the brake.
func (r *verdictRun) applyHeld(ctx context.Context, h heldEntry) error {
	cause := causeVerdict
	if h.reason == "" {
		cause = causeMissing
	}
	var inScope bool
	var oldCause string
	if err := r.a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeeper_scope WHERE gatekeeper_id = ?1
		AND device_id = ?2), coalesce((SELECT cause FROM device_restrictions WHERE gatekeeper_id = ?1 AND device_id = ?2),
		'')`, r.g.id, h.dev).Scan(&inScope, &oldCause); err != nil {
		return err
	}
	if !inScope || (h.end > 0 && h.end <= r.now) {
		return nil
	}
	result, action := machine.VerdictApplied, auditGatekeeperRestricted
	switch {
	case oldCause == causeVerdict:
		return nil
	case oldCause == causeMissing && cause == causeMissing:
		return nil
	case oldCause == causeMissing:
		if _, err := r.exec(ctx, `UPDATE device_restrictions SET cause = 'verdict', reason = ?, text = ?, end_ms = ?
			WHERE device_id = ? AND gatekeeper_id = ?`, h.reason, h.text, h.end, h.dev, r.g.id); err != nil {
			return err
		}
		action = auditGatekeeperVerdict
	default:
		if _, err := r.exec(ctx, `INSERT INTO device_restrictions (device_id, gatekeeper_id, cause, since_ms, end_ms, reason,
			text) VALUES (?, ?, ?, ?, ?, ?, ?)`, h.dev, r.g.id, cause, r.now, h.end, h.reason, h.text); err != nil {
			return err
		}
		last, err := lastOwnerDevice(ctx, r.a.tx, r.net, h.dev)
		if err != nil {
			return err
		}
		if last {
			if _, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, h.dev,
				r.g.id); err != nil {
				return err
			}
			result, action = machine.VerdictLastOwner, ""
		} else if _, err := r.exec(ctx, `INSERT INTO gatekeeper_restricts (gatekeeper_id, device_id, at_ms)
			VALUES (?, ?, ?)`, r.g.id, h.dev, r.now); err != nil {
			return err
		}
	}
	if cause == causeVerdict {
		if _, err := r.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
			AND device_id = ? AND state = 'restrict' AND result = ?`, result, r.now, r.g.id, h.dev,
			machine.VerdictHeld); err != nil {
			return err
		}
	}
	if action == "" {
		return nil
	}
	var name string
	_ = r.a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, h.dev).Scan(&name)
	if action == auditGatekeeperRestricted {
		r.restricted = append(r.restricted, WebhookObject{Type: "device", ID: h.dev, Name: name, Verified: true})
	}
	return r.audit(ctx, action, h.dev, cause, h.reason, result)
}

// heldOverWindow reports whether an apply of the held entries of the gatekeeper goes over its limit of 72 hours (the
// state before the operation): the change set needs an owner as the author or an approver (§4.5).
func heldOverWindow(ctx context.Context, q querier, networkID, gk string, now int64) bool {
	g, err := loadGatekeeper(ctx, q, networkID, gk, "DecideGatekeeperHold")
	if err != nil {
		return true
	}
	held, err := gatekeeperHeld(ctx, q, gk)
	if err != nil {
		return true
	}
	c, err := gatekeeperBrakeCounts(ctx, q, networkID, gk, now)
	if err != nil {
		return true
	}
	_, window := brakeLimits(g, c.scope)
	return c.window+int64(len(held)) > window
}

// exemptDevice is operation 130 (§4.7, question 669): an owner or an admin holds all causes of the gatekeepers of a
// device for at most 7 days (medium), or ends the exemption (low). The own device needs an approver who is not the
// author (the review). A second exemption of the device in 30 days gives alert.gatekeeper_exemption_repeated. The
// consent cause stays.
func (c *changeSet) exemptDevice(ctx context.Context, o *raftv1.ExemptDevice) error {
	const what = "ExemptDevice"
	if err := c.require(rolesAdmin, what); err != nil {
		return err
	}
	if c.proposer {
		return reject("%s: a proposer can not exempt a device", what)
	}
	if err := c.gatekeeperGate(ctx, what); err != nil {
		return err
	}
	var name string
	if err := c.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ? AND network_id = ?`, o.GetDeviceId(),
		c.net.id).Scan(&name); err != nil {
		return reject("%s: no device %q", what, clip64(o.GetDeviceId()))
	}
	var prevUntil, prevCount int64
	had := c.tx.QueryRowContext(ctx, `SELECT until_ms, count_30d FROM device_exemptions WHERE device_id = ?`,
		o.GetDeviceId()).Scan(&prevUntil, &prevCount) == nil
	if o.GetEnd() {
		if o.GetUntilMs() != 0 || o.GetReason() != "" {
			return reject("%s: the end has no time and no reason", what)
		}
		var step int64
		if err := c.tx.QueryRowContext(ctx, `SELECT consent_step_ms FROM networks WHERE id = ?`, c.net.id).
			Scan(&step); err != nil {
			return err
		}
		if !had || prevUntil <= step {
			return reject("%s: the device %s has no exemption", what, name)
		}
		// The row stays (the alert of a repeated exemption); the view device_exempt ends it at once.
		return c.exec(ctx, `UPDATE device_exemptions SET until_ms = ? WHERE device_id = ?`, step, o.GetDeviceId())
	}
	until := o.GetUntilMs()
	if until == 0 {
		until = c.now + defaultExemptionMs
	}
	if until <= c.now || until > c.now+maxExemptionMs {
		return reject("%s: the end of the exemption is after now and at most %s later", what,
			time.Duration(maxExemptionMs)*time.Millisecond)
	}
	r := o.GetReason()
	if r == "" || !utf8.ValidString(r) || utf8.RuneCountInString(r) > exemptionReasonMax || textsafe.Has(r) ||
		strings.ContainsAny(r, "\r\n\t") {
		return reject("%s: the reason is plain text of one line, 1 to %d characters", what, exemptionReasonMax)
	}
	count := int64(1)
	if had && prevUntil > c.now-exemptionMemoryMs {
		count = prevCount + 1
	}
	if err := c.exec(ctx, `INSERT OR REPLACE INTO device_exemptions (device_id, until_ms, by_user, reason, count_30d)
		VALUES (?, ?, ?, ?, ?)`, o.GetDeviceId(), until, c.author, r, count); err != nil {
		return err
	}
	if count < 2 {
		return nil
	}
	return webhookEvent(ctx, c.apply, c.net.id, EventGatekeeperExemptionRepeated, c.now, "",
		WebhookObject{Type: "device", ID: o.GetDeviceId(), Name: name, Verified: true},
		WebhookObject{Type: "user", ID: c.author, Verified: true})
}

// exemptsOwnDevice reports whether the operations exempt a device of the author (the state before): the change set
// needs an approver who is not the author (§4.7, G-11), also when the class alone does not need one.
func exemptsOwnDevice(ctx context.Context, q querier, author string, ops []*raftv1.Operation) bool {
	for _, op := range ops {
		e := op.GetExemptDevice()
		if e == nil || e.GetEnd() {
			continue
		}
		var own bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = ? AND owner_user_id = ?)`,
			e.GetDeviceId(), author).Scan(&own); err != nil || own {
			return true
		}
	}
	return false
}

// exemptOwnWarning is the text of the review for exemptsOwnDevice.
const exemptOwnWarning = "an exemption of a device of the author: an approver who is not the author is necessary"

// otherApproverAmong refuses a change set of version 1 that exempts a device of the author, or takes a restricted one out
// of the scope, when no approver is another active owner or admin (why: the text of the rejection).
func otherApproverAmong(ctx context.Context, a *apply, author string, users []string, why string) error {
	for _, u := range users {
		if u == author {
			continue
		}
		var ok bool
		if err := a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users u JOIN user_roles r ON r.user_id = u.id
			WHERE u.id = ? AND u.state = 'active' AND r.role IN ('owner', 'admin'))`, u).Scan(&ok); err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return reject("%s", why)
}

// resumeWaiting applies the restrict verdicts that a paused gatekeeper recorded, through the rule of the last active
// owner and the brake (§4.3, at the resume).
func resumeWaiting(ctx context.Context, c *changeSet, g *gatekeeperRow) error {
	g.paused.Valid, g.stopped.Valid = false, false // the resume ended both; the brake stays
	r := &verdictRun{a: c.apply, net: c.net.id, g: g, now: c.now}
	if err := r.retryWaiting(ctx, machine.VerdictRecorded); err != nil {
		return err
	}
	return r.events(ctx)
}

// GatekeeperBrake is the state of the brake of a gatekeeper for the frontends of the admins (plan 79 §4.10): the new
// causes in the last hour and in 72 hours with their limits, the new causes of all gatekeepers of the network in 72
// hours with the limit of the network, and the size of the scope.
type GatekeeperBrake struct {
	Hour, HourLimit, Window, WindowLimit, Network, NetworkLimit, Scope int64
}

// GatekeeperBrakeOf computes the brake of the gatekeeper id of the network at the time now (the time of the state).
func GatekeeperBrakeOf(ctx context.Context, q querier, networkID, id string, now int64) (GatekeeperBrake, error) {
	g, err := loadGatekeeper(ctx, q, networkID, id, "the brake")
	if err != nil {
		return GatekeeperBrake{}, err
	}
	c, err := gatekeeperBrakeCounts(ctx, q, networkID, id, now)
	if err != nil {
		return GatekeeperBrake{}, err
	}
	hour, window := brakeLimits(g, c.scope)
	return GatekeeperBrake{Hour: c.hour, HourLimit: hour, Window: c.window, WindowLimit: window, Network: c.network,
		NetworkLimit: networkBrakeLimit, Scope: c.scope}, nil
}

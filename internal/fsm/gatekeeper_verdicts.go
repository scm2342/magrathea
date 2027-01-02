package fsm

// The verdicts of a gatekeeper (release 0.60, plan 79 §4.3, ADR-0105 items 3 and 4): a node forwards a batch that the
// gatekeeper signed (COMMAND_TYPE_GATEKEEPER_VERDICTS). The state machine of each node checks the signature with the
// current key of the gatekeeper, the network, the gatekeeper and the time of the batch (later than the last batch, near
// the time of the state), so one node alone can not make, change or replay a verdict. An entry `restrict` adds the cause
// of this gatekeeper to a device of its scope; an entry `ok` removes only the cause of the same gatekeeper. The state
// machine writes the audit lines and the webhook events of each change of the state of a device (idempotent).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The webhook events of the verdicts (plan 79 §4.10).
const (
	EventGatekeeperRestricted = hookevent.GatekeeperRestricted
	EventGatekeeperReleased   = hookevent.GatekeeperReleased
)

// verdictPastMs: a batch can be this much older than the time of the state (question 663). The upper bound is
// timeToleranceMs after the time of the state.
const verdictPastMs = 10 * 60_000

// verdictAheadMs: the seal of an entry with a batch counts at most this much after the time of a majority of the nodes
// (verdictTime). The voters sign the start of each hour, so a healthy network needs approximately 1 hour; the rest is for
// statements that failed.
const verdictAheadMs = 3 * 3600_000

// The audit actions of the state machine for the gatekeepers (plan 79 §4.10).
const (
	auditGatekeeperRestricted = "gatekeeper.restricted" // a cause of a gatekeeper started
	auditGatekeeperReleased   = "gatekeeper.released"   // a cause of a gatekeeper ended
	auditGatekeeperVerdict    = "gatekeeper.verdict"    // the reason, the text or the end of a cause changed
)

// applyGatekeeperVerdicts is COMMAND_TYPE_GATEKEEPER_VERDICTS (plan 79 §4.3), in the order of §4.3.
func applyGatekeeperVerdicts(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	// 1. The gate, the gatekeeper of the network; not revoked, not expired at the time of the state.
	if open, err := gateOpen(ctx, a, featureGatekeeper); err != nil {
		return err
	} else if !open {
		return reject("verdicts need the feature %s on all server nodes", featureGatekeeper)
	}
	p := &raftv1.GatekeeperVerdicts{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed GatekeeperVerdicts")
	}
	if len(p.GetBatch().GetBody()) > machine.MaxVerdictBatchBytes {
		return reject("the batch has more than %d bytes", machine.MaxVerdictBatchBytes)
	}
	b := &signv1.GatekeeperVerdictBatch{}
	if err := proto.Unmarshal(p.GetBatch().GetBody(), b); err != nil {
		return reject("malformed batch of verdicts")
	}
	if err := machine.CheckVerdictBatch(b); err != nil {
		return reject("%v", err)
	}
	if b.GetNetworkId() != net.id {
		return reject("the batch is for another network (%q)", clip64(b.GetNetworkId()))
	}
	g, err := loadGatekeeper(ctx, a.tx, net.id, b.GetGatekeeperId(), "verdicts")
	if err != nil {
		return err
	}
	// now is the time of the state (a majority of the nodes, S-177) for the brake and the causes; at is the time for the
	// expiry and the window of the batch.
	now := a.hwm
	at, err := verdictTime(ctx, a, net.id)
	if err != nil {
		return err
	}
	if g.revoked.Valid {
		return reject("verdicts: the gatekeeper %s is revoked", g.name)
	}
	if g.expiresMs <= at {
		return reject("verdicts: the gatekeeper %s expired", g.name)
	}
	// 2. The signature with the current key (the old key of a rotation is refused).
	var key []byte
	var last int64
	if err := a.tx.QueryRowContext(ctx, `SELECT public_key, last_time_ms FROM gatekeepers WHERE id = ?`, g.id).
		Scan(&key, &last); err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeGatekeeperVerdict, p.GetBatch(),
		sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return reject("verdicts: the signature of the gatekeeper %s: %v", g.name, err)
	}
	// 3. The time (question 663, G-16): later than the last batch, in the window of the time of the state. The reason
	// has the time of the state, so that the operator of the other system sees a wrong clock.
	t := b.GetTimeMs()
	switch {
	case t <= last:
		return reject("verdicts: the time of the batch (%d) is not after the time of the last batch (%d); the time of "+
			"the state is %d", t, last, at)
	case t > at+timeToleranceMs || t < at-verdictPastMs:
		return reject("verdicts: the time of the batch (%d) is not within 10 minutes of the time of the state (%d)", t, at)
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE gatekeepers SET last_time_ms = ? WHERE id = ?`, t, g.id); err != nil {
		return err
	}
	// 4. to 7. The entries.
	r := &verdictRun{a: a, net: net.id, g: g, now: now}
	for _, v := range b.GetVerdicts() {
		if err := r.entry(ctx, v, t); err != nil {
			return err
		}
	}
	return r.events(ctx)
}

// verdictTime is the time for the expiry of the gatekeeper and the window of a batch. In a quiet network the time of
// the state is old (a follower can seal nothing for days), and a refused entry does not move it, so the seal of this
// entry counts when it is later. One node selects its seal, so the seal counts only up to verdictAheadMs after a time
// that more than half of the nodes gave: the time of the state, or the hourly statement of the voters (the last consent
// step). Else one node with a false seal and the key of the gatekeeper could move last_time_ms far ahead, and the
// network would refuse each later batch, also each ok (S-666).
func verdictTime(ctx context.Context, a *apply, networkID string) (int64, error) {
	var step int64
	if err := a.tx.QueryRowContext(ctx, `SELECT consent_step_ms FROM networks WHERE id = ?`, networkID).Scan(&step); err != nil {
		return 0, err
	}
	return max(a.hwm, min(a.env.GetSubmittedMs(), max(a.hwm, step)+verdictAheadMs)), nil
}

// verdictRun is the application of the entries of one batch or one step for one gatekeeper.
type verdictRun struct {
	a                    *apply
	net                  string
	g                    *gatekeeperRow
	now                  int64
	restricted, released []WebhookObject
	entered              int64 // the devices of an automatic change that entered the scope (gatekeeper_auto.go)
}

// entry applies one entry of a batch with the time t.
func (r *verdictRun) entry(ctx context.Context, v *signv1.GatekeeperVerdict, t int64) error {
	if machine.CheckVerdict(v, t) != "" {
		return nil // the server gives the result; nothing is recorded
	}
	dev := v.GetDeviceId()
	var name string
	err := r.a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ? AND network_id = ?`, dev, r.net).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // unknown-device: no row (a server node is never in devices)
	}
	if err != nil {
		return err
	}
	var prevState, prevReason, prevText string
	var prevEnd, prevChanged int64
	err = r.a.tx.QueryRowContext(ctx, `SELECT state, reason, text, end_ms, changed_ms FROM gatekeeper_verdicts
		WHERE gatekeeper_id = ? AND device_id = ?`, r.g.id, dev).Scan(&prevState, &prevReason, &prevText, &prevEnd, &prevChanged)
	hadRow := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var result, action string
	switch v.GetState() {
	case "ok": // G-04: only the cause of this gatekeeper, also outside the scope
		if err := r.keepComputed(ctx, dev); err != nil { // the first ok ends the computed cause as a row
			return err
		}
		n, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, dev, r.g.id)
		if err != nil {
			return err
		}
		if _, err := r.exec(ctx, `DELETE FROM gatekeeper_held WHERE device_id = ? AND gatekeeper_id = ?`, dev, r.g.id); err != nil {
			return err
		}
		result = machine.VerdictUnchanged
		if n > 0 {
			result, action = machine.VerdictApplied, auditGatekeeperReleased
			r.released = append(r.released, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		}
	case "restrict":
		// The device can have the computed cause of a required scope: it is restricted already, so the restrict is no new
		// cause. The computed cause becomes a row, and the restrict changes it (not counted by the brake; question 664).
		if err := r.keepComputed(ctx, dev); err != nil {
			return err
		}
		if result, action, err = r.restrict(ctx, dev, v.GetReason(), v.GetText(), v.GetEndMs()); err != nil {
			return err
		}
		if action == auditGatekeeperRestricted {
			r.restricted = append(r.restricted, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		}
	}
	if !hadRow || prevState != v.GetState() || prevReason != v.GetReason() || prevText != v.GetText() ||
		prevEnd != v.GetEndMs() {
		prevChanged = r.now
	}
	if _, err := r.exec(ctx, `INSERT INTO gatekeeper_verdicts (gatekeeper_id, device_id, state, reason, text, time_ms,
		end_ms, result, changed_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (gatekeeper_id, device_id) DO UPDATE SET
		state = excluded.state, reason = excluded.reason, text = excluded.text, time_ms = excluded.time_ms,
		end_ms = excluded.end_ms, result = excluded.result, changed_ms = excluded.changed_ms`, r.g.id, dev, v.GetState(),
		v.GetReason(), v.GetText(), t, v.GetEndMs(), result, prevChanged); err != nil {
		return err
	}
	if action == "" {
		return nil // the state of the device did not change: no audit line (idempotent)
	}
	return r.audit(ctx, action, dev, v.GetState(), v.GetReason(), result)
}

// restrict applies a restrict of the device (§4.3 item 6): the scope, the pause, the rule of the last active owner,
// then the cause. action is the audit action of a change of the cause ("" for none).
func (r *verdictRun) restrict(ctx context.Context, dev, reason, text string, end int64) (result, action string, err error) {
	var inScope, member bool
	if err := r.a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeeper_scope WHERE gatekeeper_id = ?1 AND
		device_id = ?2), EXISTS (SELECT 1 FROM gatekeeper_members WHERE gatekeeper_id = ?1 AND device_id = ?2)`, r.g.id, dev).
		Scan(&inScope, &member); err != nil {
		return "", "", err
	}
	if !inScope {
		traffic := false
		if member {
			if traffic, err = carriesTraffic(ctx, r.a.tx, dev); err != nil {
				return "", "", err
			}
		}
		if traffic {
			return machine.VerdictCarriesTraffic, "", nil
		}
		return machine.VerdictOutsideScope, "", nil
	}
	if r.g.paused.Valid {
		return machine.VerdictRecorded, "", nil // the existing cause stays (question 669)
	}
	var oldCause, oldReason, oldText string
	var oldEnd int64
	err = r.a.tx.QueryRowContext(ctx, `SELECT cause, reason, text, end_ms FROM device_restrictions WHERE device_id = ? AND
		gatekeeper_id = ?`, dev, r.g.id).Scan(&oldCause, &oldReason, &oldText, &oldEnd)
	switch {
	case err == nil: // the cause is there: a change of its text or end, or nothing
		if oldCause == "verdict" && oldReason == reason && oldText == text && oldEnd == end {
			return machine.VerdictUnchanged, "", nil
		}
		if _, err := r.exec(ctx, `UPDATE device_restrictions SET cause = 'verdict', reason = ?, text = ?, end_ms = ?
			WHERE device_id = ? AND gatekeeper_id = ?`, reason, text, end, dev, r.g.id); err != nil {
			return "", "", err
		}
		return machine.VerdictApplied, auditGatekeeperVerdict, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", "", err
	}
	return r.startCause(ctx, dev, causeVerdict, reason, text, end)
}

// The causes of a gatekeeper in device_restrictions (§4.2): a verdict restrict, or a missing verdict of the mode
// required (its reason and its text are empty).
const (
	causeVerdict = "verdict"
	causeMissing = "missing"
)

// keepComputed writes the computed cause of the device (the view gatekeeper_causes), if it has one, as the row missing: a
// new verdict ends the computed cause, and the restriction must not end with it.
func (r *verdictRun) keepComputed(ctx context.Context, dev string) error {
	_, err := r.exec(ctx, `INSERT INTO device_restrictions (device_id, gatekeeper_id, cause, since_ms, end_ms, reason, text)
		SELECT device_id, gatekeeper_id, 'missing', ?, 0, '', '' FROM gatekeeper_causes WHERE gatekeeper_id = ?
			AND device_id = ? AND computed = 1`, r.now, r.g.id, dev)
	return err
}

// startCause writes a new cause of the gatekeeper (a verdict, or a missing verdict of the step), in the order of §4.3
// item 6: the rule of the last active owner (G-09: the result last-owner, and the step tries again), then the brake
// (§4.5: the result held, in gatekeeper_held), then the row, counted in gatekeeper_restricts.
func (r *verdictRun) startCause(ctx context.Context, dev, cause, reason, text string, end int64) (result, action string,
	err error) {
	if _, err := r.exec(ctx, `INSERT INTO device_restrictions (device_id, gatekeeper_id, cause, since_ms, end_ms, reason,
		text) VALUES (?, ?, ?, ?, ?, ?, ?)`, dev, r.g.id, cause, r.now, end, reason, text); err != nil {
		return "", "", err
	}
	last, err := lastOwnerDevice(ctx, r.a.tx, r.net, dev)
	if err != nil {
		return "", "", err
	}
	held := false
	if !last {
		if held, err = r.brakeHolds(ctx); err != nil {
			return "", "", err
		}
	}
	if last || held {
		if _, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, dev,
			r.g.id); err != nil {
			return "", "", err
		}
	}
	switch {
	case last:
		return machine.VerdictLastOwner, "", nil
	case held:
		return machine.VerdictHeld, "", r.hold(ctx, dev, cause, reason, text, end)
	}
	if _, err := r.exec(ctx, `INSERT INTO gatekeeper_restricts (gatekeeper_id, device_id, at_ms) VALUES (?, ?, ?)`, r.g.id,
		dev, r.now); err != nil {
		return "", "", err
	}
	return machine.VerdictApplied, auditGatekeeperRestricted, nil
}

// lastOwnerDevice reports whether the device belongs to an active owner and, with its causes, no active owner has an
// active device that can call the API and has no restriction (ADR-0105 item 2): the way out through the API must stay for
// an owner. An unmanaged device, a Kubernetes Service and a workload can not call it (S-674).
func lastOwnerDevice(ctx context.Context, q querier, networkID, dev string) (bool, error) {
	var owner bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices d JOIN users u ON u.id = d.owner_user_id
		AND u.state = 'active' JOIN user_roles r ON r.user_id = u.id AND r.role = 'owner' WHERE d.id = ?)`, dev).
		Scan(&owner); err != nil || !owner {
		return false, err
	}
	var free bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices d JOIN users u ON u.id = d.owner_user_id
		AND u.state = 'active' JOIN user_roles r ON r.user_id = u.id AND r.role = 'owner'
		WHERE d.network_id = ? AND d.state = 'active' AND d.id NOT IN (SELECT device_id FROM restricted_devices)
			AND NOT EXISTS (SELECT 1 FROM unmanaged_devices x WHERE x.device_id = d.id)
			AND NOT EXISTS (SELECT 1 FROM k8s_proxies x WHERE x.device_id = d.id)
			AND NOT EXISTS (SELECT 1 FROM workload_instances x WHERE x.device_id = d.id))`,
		networkID).Scan(&free)
	return !free, err
}

// carriesTraffic reports whether the device carries traffic for other hosts (a gateway, an exit node, the host of a
// bridge, a destination for the repair; ADR-0105 item 2).
func carriesTraffic(ctx context.Context, q querier, dev string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM route_gateways WHERE device_id = ?1)
		OR EXISTS (SELECT 1 FROM exit_nodes WHERE device_id = ?1)
		OR EXISTS (SELECT 1 FROM wireguard_bridges WHERE device_id = ?1 AND deleted_ms IS NULL)
		OR EXISTS (SELECT 1 FROM gatekeeper_destinations x JOIN gatekeepers g ON g.id = x.gatekeeper_id
			AND g.revoked_ms IS NULL WHERE x.target_kind = 'device' AND x.target_id = ?1)`, dev).Scan(&on)
	return on, err
}

func (r *verdictRun) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := r.a.tx.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// audit writes the audit line of a change of a device (the actor is the gatekeeper: its kind and its ID, plan 79 §4.1).
func (r *verdictRun) audit(ctx context.Context, action, dev, state, reason, result string) error {
	return stateAudit(ctx, r.a, r.net, r.now, r.g.id, action, dev, map[string]any{"kind": "gatekeeper",
		"gatekeeper": r.g.name, "state": state, "reason": reason, "result": result})
}

// events writes the webhook events of the run: gatekeeper.restricted for the new causes and gatekeeper.released for
// the ended causes (at most maxWebhookObjects devices in one event).
func (r *verdictRun) events(ctx context.Context) error {
	gk := WebhookObject{Type: "gatekeeper", ID: r.g.id, Name: r.g.name, Verified: true}
	for _, e := range []struct {
		kind string
		list []WebhookObject
	}{{EventGatekeeperRestricted, r.restricted}, {EventGatekeeperReleased, r.released}} {
		if len(e.list) == 0 {
			continue
		}
		if err := webhookEvent(ctx, r.a, r.net, e.kind, r.now, "", append([]WebhookObject{gk}, e.list...)...); err != nil {
			return err
		}
	}
	return nil
}

// stateAudit writes an audit line of the state machine (plan 79 §4.10): each node writes the same line (the ID comes
// from the index of the entry and a counter), so one node can not leave it out. The node is the submitter of the entry.
func stateAudit(ctx context.Context, a *apply, networkID string, timeMs int64, actor, action, target string,
	details map[string]any) error {
	a.audits++
	seed := sha256.Sum256(fmt.Appendf(nil, "magrathea/state-audit/%d/%d", a.index, a.audits))
	id, err := ids.NewFrom(ids.AuditEvent, time.UnixMilli(max(timeMs, 0)), bytes.NewReader(seed[:]))
	if err != nil {
		return err
	}
	var raw []byte
	var stored any
	if len(details) > 0 {
		if raw, err = json.Marshal(details); err != nil {
			return err
		}
		if len(raw) > MaxAuditDetails {
			raw, _ = json.Marshal(map[string]any{"truncated": true})
		}
		stored = raw
	}
	actor, target = textsafe.Clean(actor), textsafe.Clean(target)
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO audit_events (id, network_id, time_ms, node_id, actor, action, target,
		details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, networkID, timeMs, a.env.GetSubmitter(), actor, action, target,
		stored); err != nil {
		return err
	}
	return chainEvent(ctx, a, networkID, auditchain.Event{ID: id, TimeMs: timeMs, NodeID: a.env.GetSubmitter(),
		Actor: actor, Action: action, Target: target, Details: raw})
}

// gatekeeperStep is the part of the gatekeepers in the hourly step (applyConsentStep, with the time of the voters;
// §4.6). last is the time of the step before (0: none). For each gatekeeper that is not revoked: the expiry (the end of
// the causes) and the alerts before it, the alert of a pause, the end of the verdicts, the causes of devices that left
// the scope, the ended join grace, the restrict verdicts that wait for their cause, and the mode required.
// The ended exemptions go 30 days after their end (the alert of a repeated exemption needs them).
func gatekeeperStep(ctx context.Context, a *apply, networkID string, last, now int64) error {
	if open, err := gateOpen(ctx, a, featureGatekeeper); err != nil || !open {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM device_exemptions WHERE until_ms <= ? AND device_id IN
		(SELECT id FROM devices WHERE network_id = ?)`, now-exemptionMemoryMs, networkID); err != nil {
		return err
	}
	list, err := column(ctx, a.tx, `SELECT id FROM gatekeepers WHERE network_id = ? AND revoked_ms IS NULL ORDER BY id`,
		networkID)
	if err != nil {
		return err
	}
	for _, id := range list {
		g, err := loadGatekeeper(ctx, a.tx, networkID, id, "step")
		if err != nil {
			return err
		}
		if g.expiresMs <= now {
			if err := expireGatekeeper(ctx, a, networkID, g, now); err != nil {
				return err
			}
			continue
		}
		r := &verdictRun{a: a, net: networkID, g: g, now: now}
		if err := r.alerts(ctx, last); err != nil {
			return err
		}
		if err := r.endVerdicts(ctx); err != nil {
			return err
		}
		if err := r.leftScope(ctx); err != nil {
			return err
		}
		if _, err := r.exec(ctx, `DELETE FROM gatekeeper_join_grace WHERE gatekeeper_id = ? AND until_ms <= ?`, g.id,
			now); err != nil {
			return err
		}
		if !g.paused.Valid {
			if err := r.retryWaiting(ctx, false); err != nil {
				return err
			}
			if g.mode == gatekeeperModeRequired && !g.stopped.Valid {
				if err := r.requiredStep(ctx); err != nil {
					return err
				}
			}
		}
		if err := r.events(ctx); err != nil {
			return err
		}
	}
	return nil
}

// endVerdicts ends the causes of the gatekeeper whose end came, and marks the verdicts.
func (r *verdictRun) endVerdicts(ctx context.Context) error {
	ended, err := column(ctx, r.a.tx, `SELECT device_id FROM device_restrictions WHERE gatekeeper_id = ? AND end_ms > 0
		AND end_ms <= ? ORDER BY device_id`, r.g.id, r.now)
	if err != nil {
		return err
	}
	for _, dev := range ended {
		if _, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, dev,
			r.g.id); err != nil {
			return err
		}
		var name string
		_ = r.a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, dev).Scan(&name)
		r.released = append(r.released, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		if err := r.audit(ctx, auditGatekeeperReleased, dev, "restrict", "", machine.VerdictEnded); err != nil {
			return err
		}
	}
	if _, err := r.exec(ctx, `DELETE FROM gatekeeper_held WHERE gatekeeper_id = ? AND end_ms > 0 AND end_ms <= ?`, r.g.id,
		r.now); err != nil {
		return err
	}
	_, err = r.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
		AND state = 'restrict' AND end_ms > 0 AND end_ms <= ? AND result <> ?`, machine.VerdictEnded, r.now, r.g.id, r.now,
		machine.VerdictEnded)
	return err
}

// retryWaiting writes the causes of the restrict verdicts that gave none yet (S-668): last-owner (the rule permits it
// now), recorded (a paused gatekeeper after the resume), outside-scope and carries-traffic (the device is in the scope
// now), and the verdict of a device that left the scope with its cause and came back. Not a held verdict, and not one
// that ended or that a person dropped. The causes go through the rule of the last active owner and the brake; but a
// device that has the computed cause of the mode required now is restricted already, so its restrict is not counted.
// start: the gatekeeper started just now (the resume, the switch to the mode required), so each cause is a new one.
func (r *verdictRun) retryWaiting(ctx context.Context, start bool) error {
	rows, err := r.a.tx.QueryContext(ctx, `SELECT v.device_id, v.reason, v.text, v.end_ms, v.result, d.name
		FROM gatekeeper_verdicts v JOIN devices d ON d.id = v.device_id
			JOIN gatekeeper_scope s ON s.gatekeeper_id = v.gatekeeper_id AND s.device_id = v.device_id
		WHERE v.gatekeeper_id = ?1 AND v.state = 'restrict' AND v.result NOT IN (?2, ?3) AND (v.end_ms = 0 OR v.end_ms > ?4)
			AND NOT EXISTS (SELECT 1 FROM device_restrictions x WHERE x.gatekeeper_id = ?1 AND x.device_id = v.device_id)
			AND NOT EXISTS (SELECT 1 FROM gatekeeper_held x WHERE x.gatekeeper_id = ?1 AND x.device_id = v.device_id)
		ORDER BY v.device_id`, r.g.id, machine.VerdictEnded, machine.VerdictDropped, r.now)
	if err != nil {
		return err
	}
	type waiting struct {
		dev, reason, text, before, name string
		end                             int64
	}
	var list []waiting
	for rows.Next() {
		var w waiting
		if err := rows.Scan(&w.dev, &w.reason, &w.text, &w.end, &w.before, &w.name); err != nil {
			rows.Close()
			return err
		}
		list = append(list, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, w := range list {
		if !start {
			if err := r.keepComputed(ctx, w.dev); err != nil {
				return err
			}
		}
		result, action, err := r.restrict(ctx, w.dev, w.reason, w.text, w.end)
		if err != nil {
			return err
		}
		if result == w.before && action == "" {
			continue
		}
		if _, err := r.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
			AND device_id = ?`, result, r.now, r.g.id, w.dev); err != nil {
			return err
		}
		if action == "" {
			continue
		}
		if action == auditGatekeeperRestricted {
			r.restricted = append(r.restricted, WebhookObject{Type: "device", ID: w.dev, Name: w.name, Verified: true})
		}
		if err := r.audit(ctx, action, w.dev, "restrict", w.reason, result); err != nil {
			return err
		}
	}
	return nil
}

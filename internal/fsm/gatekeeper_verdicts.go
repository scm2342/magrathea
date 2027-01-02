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
	now := a.hwm
	if g.revoked.Valid {
		return reject("verdicts: the gatekeeper %s is revoked", g.name)
	}
	if g.expiresMs <= now {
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
			"the state is %d", t, last, now)
	case t > now+timeToleranceMs || t < now-verdictPastMs:
		return reject("verdicts: the time of the batch (%d) is not within 10 minutes of the time of the state (%d)", t, now)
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

// verdictRun is the application of the entries of one batch or one step for one gatekeeper.
type verdictRun struct {
	a                    *apply
	net                  string
	g                    *gatekeeperRow
	now                  int64
	restricted, released []WebhookObject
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
	return r.startCause(ctx, dev, reason, text, end)
}

// startCause writes a new cause of the gatekeeper, unless the rule of the last active owner refuses it (§4.3, G-09):
// then the verdict is recorded with the result last-owner, and the step tries again.
func (r *verdictRun) startCause(ctx context.Context, dev, reason, text string, end int64) (result, action string, err error) {
	if _, err := r.exec(ctx, `INSERT INTO device_restrictions (device_id, gatekeeper_id, cause, since_ms, end_ms, reason,
		text) VALUES (?, ?, 'verdict', ?, ?, ?, ?)`, dev, r.g.id, r.now, end, reason, text); err != nil {
		return "", "", err
	}
	last, err := lastOwnerDevice(ctx, r.a.tx, r.net, dev)
	if err != nil {
		return "", "", err
	}
	if last {
		if _, err := r.exec(ctx, `DELETE FROM device_restrictions WHERE device_id = ? AND gatekeeper_id = ?`, dev,
			r.g.id); err != nil {
			return "", "", err
		}
		return machine.VerdictLastOwner, "", nil
	}
	return machine.VerdictApplied, auditGatekeeperRestricted, nil
}

// lastOwnerDevice reports whether the device belongs to an active owner and, with its causes, no active owner has an
// active device without a restriction (ADR-0105 item 2): the way out through the API must stay for an owner.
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
		WHERE d.network_id = ? AND d.state = 'active' AND d.id NOT IN (SELECT device_id FROM restricted_devices))`,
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

// gatekeeperStep is the part of the gatekeepers in the hourly step (applyConsentStep, with the time of the voters):
// the end of the verdicts with an end, and the verdicts with the result last-owner that the rule permits now (§4.6).
func gatekeeperStep(ctx context.Context, a *apply, networkID string, now int64) error {
	if open, err := gateOpen(ctx, a, featureGatekeeper); err != nil || !open {
		return err
	}
	list, err := column(ctx, a.tx, `SELECT id FROM gatekeepers WHERE network_id = ? ORDER BY id`, networkID)
	if err != nil {
		return err
	}
	for _, id := range list {
		g, err := loadGatekeeper(ctx, a.tx, networkID, id, "step")
		if err != nil {
			return err
		}
		r := &verdictRun{a: a, net: networkID, g: g, now: now}
		if err := r.endVerdicts(ctx); err != nil {
			return err
		}
		if !g.revoked.Valid && !g.paused.Valid && g.expiresMs > now {
			if err := r.retryLastOwner(ctx); err != nil {
				return err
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
	_, err = r.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
		AND state = 'restrict' AND end_ms > 0 AND end_ms <= ? AND result <> ?`, machine.VerdictEnded, r.now, r.g.id, r.now,
		machine.VerdictEnded)
	return err
}

// retryLastOwner writes the causes of the verdicts with the result last-owner when the rule permits them now.
func (r *verdictRun) retryLastOwner(ctx context.Context) error {
	rows, err := r.a.tx.QueryContext(ctx, `SELECT v.device_id, v.reason, v.text, v.end_ms, d.name FROM gatekeeper_verdicts v
		JOIN devices d ON d.id = v.device_id WHERE v.gatekeeper_id = ? AND v.state = 'restrict' AND v.result = ?
		ORDER BY v.device_id`, r.g.id, machine.VerdictLastOwner)
	if err != nil {
		return err
	}
	type waiting struct {
		dev, reason, text, name string
		end                     int64
	}
	var list []waiting
	for rows.Next() {
		var w waiting
		if err := rows.Scan(&w.dev, &w.reason, &w.text, &w.end, &w.name); err != nil {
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
		var inScope, hasCause bool
		if err := r.a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeeper_scope WHERE gatekeeper_id = ?1
			AND device_id = ?2), EXISTS (SELECT 1 FROM device_restrictions WHERE gatekeeper_id = ?1 AND device_id = ?2)`,
			r.g.id, w.dev).Scan(&inScope, &hasCause); err != nil {
			return err
		}
		if !inScope || hasCause {
			continue
		}
		result, action, err := r.startCause(ctx, w.dev, w.reason, w.text, w.end)
		if err != nil {
			return err
		}
		if result != machine.VerdictApplied {
			continue
		}
		if _, err := r.exec(ctx, `UPDATE gatekeeper_verdicts SET result = ?, changed_ms = ? WHERE gatekeeper_id = ?
			AND device_id = ?`, result, r.now, r.g.id, w.dev); err != nil {
			return err
		}
		r.restricted = append(r.restricted, WebhookObject{Type: "device", ID: w.dev, Name: w.name, Verified: true})
		if err := r.audit(ctx, action, w.dev, "restrict", w.reason, result); err != nil {
			return err
		}
	}
	return nil
}

package fsm

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// The staged rollout (plans/08 G7). A change set that changes the configuration of more than RolloutThreshold
// hosts goes first to a canary set: RolloutCanaryPercent of the affected hosts, at least one, the service devices
// first. The nodes give the other affected hosts their previous configuration until the leader ends the canary
// phase (EndRollout). The operation RolloutNow skips it.
const (
	RolloutThreshold     = 20
	RolloutCanaryPercent = 5
)

// startRollout starts a staged rollout for the applied change set when its effects are large enough. A new
// rollout replaces the previous one: its held hosts get the newest configuration with the new canary phase.
func startRollout(ctx context.Context, a *apply, in *csInput, rv *Review, now int64) error {
	for _, op := range in.cs.GetOperations() {
		if op.GetRolloutNow() != nil {
			_, err := a.tx.ExecContext(ctx, `DELETE FROM rollouts WHERE network_id = ?`, in.net.id)
			return err
		}
	}
	if rv == nil || rv.Effects == nil || len(rv.Effects.Hosts) <= RolloutThreshold {
		return nil
	}
	// Devices only: the server nodes are not canaries; they get the change at the end, as the held hosts.
	type host struct {
		id      string
		service bool
	}
	var hosts []host
	var nodes []string
	for _, id := range rv.Effects.Hosts {
		var profile sql.NullString
		err := a.tx.QueryRowContext(ctx, `SELECT owner_profile_id FROM devices WHERE id = ?`, id).Scan(&profile)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			nodes = append(nodes, id)
		case err != nil:
			return err
		default:
			hosts = append(hosts, host{id, profile.Valid})
		}
	}
	slices.SortFunc(hosts, func(x, y host) int {
		if x.service != y.service {
			if x.service {
				return -1
			}
			return 1
		}
		return strings.Compare(x.id, y.id)
	})
	n := max(1, (len(hosts)*RolloutCanaryPercent+99)/100)
	if len(hosts) == 0 {
		return nil
	}
	var canaries, held []string
	for i, h := range hosts {
		if i < n {
			canaries = append(canaries, h.id)
		} else {
			held = append(held, h.id)
		}
	}
	held = append(held, nodes...)
	slices.Sort(held)
	_, err := a.tx.ExecContext(ctx, `INSERT INTO rollouts VALUES (?, ?, ?, ?, ?, ?, 'canary', '') ON CONFLICT (network_id) DO UPDATE SET
		start_index = excluded.start_index, revision = excluded.revision, started_ms = excluded.started_ms,
		canaries = excluded.canaries, held = excluded.held, state = 'canary', reason = ''`,
		in.net.id, a.index, in.current+1, now, strings.Join(canaries, "\n"), strings.Join(held, "\n"))
	return err
}

// activeRollout returns the state and the canaries of the rollout with start_index.
func activeRollout(ctx context.Context, a *apply, networkID string, start uint64) (state string, canaries []string, err error) {
	var list string
	err = a.tx.QueryRowContext(ctx, `SELECT state, canaries FROM rollouts WHERE network_id = ? AND start_index = ?`,
		networkID, start).Scan(&state, &list)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, reject("no rollout %d", start)
	}
	return state, strings.Split(list, "\n"), err
}

// applyCanaryReport records the health of a canary (node-signed).
func applyCanaryReport(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.CanaryReport{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed CanaryReport")
	}
	state, canaries, err := activeRollout(ctx, a, net.id, p.GetStartIndex())
	if err != nil {
		return err
	}
	switch {
	case state != "canary":
		return reject("rollout %d is %s", p.GetStartIndex(), state)
	case !slices.Contains(canaries, p.GetDeviceId()):
		return reject("device %s is not a canary", p.GetDeviceId())
	case len(p.GetReason()) > 500:
		return reject("reason too long")
	}
	ok := 0
	if p.GetOk() {
		ok = 1
	}
	// A failure stays: a later success of the same canary does not hide it.
	_, err = a.tx.ExecContext(ctx, `INSERT INTO canary_reports VALUES (?, ?, ?, ?) ON CONFLICT (start_index, device_id)
		DO UPDATE SET ok = min(ok, excluded.ok), reason = CASE WHEN excluded.ok = 0 THEN excluded.reason ELSE reason END`,
		p.GetStartIndex(), p.GetDeviceId(), ok, p.GetReason())
	return err
}

// The times of the canary phase (the same as the leader, internal/server): done after rolloutWaitMs when all
// canaries reported success, or after rolloutMaxMs without a failure.
const (
	rolloutWaitMs = 2 * 60_000
	rolloutMaxMs  = 10 * 60_000
)

// rolloutMayEnd checks the end of a rollout as done with the gate check/fixes-0.39.2 (S-180): no canary reported a
// failure, and the time is after the waiting time (all canaries healthy) or after the maximum time.
func rolloutMayEnd(ctx context.Context, a *apply, networkID string, start uint64) error {
	var started int64
	var canaries string
	if err := a.tx.QueryRowContext(ctx, `SELECT started_ms, canaries FROM rollouts WHERE network_id = ?`, networkID).
		Scan(&started, &canaries); err != nil {
		return err
	}
	var ok, failed int
	if err := a.tx.QueryRowContext(ctx, `SELECT coalesce(sum(ok), 0), coalesce(sum(1 - ok), 0) FROM canary_reports
		WHERE start_index = ?`, start).Scan(&ok, &failed); err != nil {
		return err
	}
	// S-195 (SR-2026-12-09): the seal of one node can be up to the tolerance ahead (as long as the canary phase): count
	// with the time of the state (a majority of the nodes, S-177), or the seal minus the tolerance when the state time
	// is older (a quiet cluster: the end comes at most one tolerance later).
	now := a.env.GetSubmittedMs()
	if a.sealed {
		now = max(a.hwm, now-timeToleranceMs)
	}
	elapsed := now - started
	n := len(strings.Split(canaries, "\n"))
	if canaries == "" {
		n = 0
	}
	switch {
	case failed > 0:
		return reject("rollout %d: a canary reported a failure (only halted)", start)
	case elapsed >= rolloutWaitMs && ok >= n, elapsed >= rolloutMaxMs:
		return nil
	}
	return reject("rollout %d: %d of %d canaries are healthy after %d s (done after %d s with all, or %d s)", start,
		ok, n, elapsed/1000, rolloutWaitMs/1000, rolloutMaxMs/1000)
}

// applyEndRollout ends the canary phase (node-signed by the leader): done or halted.
func applyEndRollout(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.EndRollout{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed EndRollout")
	}
	state, _, err := activeRollout(ctx, a, net.id, p.GetStartIndex())
	if err != nil {
		return err
	}
	if state != "canary" {
		return reject("rollout %d is %s", p.GetStartIndex(), state)
	}
	if p.GetState() != "done" && p.GetState() != "halted" {
		return reject("rollout state %q (done or halted)", p.GetState())
	}
	if p.GetState() == "done" {
		gated, err := fixes0392(ctx, a)
		if err != nil {
			return err
		}
		if gated {
			if err := rolloutMayEnd(ctx, a, net.id, p.GetStartIndex()); err != nil {
				return err
			}
		}
	}
	if err := checkText("reason", p.GetReason()+" ", 500); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE rollouts SET state = ?, reason = ? WHERE network_id = ?`, p.GetState(),
		p.GetReason(), net.id)
	return err
}

// continueRollout sends a halted rollout to all hosts (an owner or admin).
func (c *changeSet) continueRollout(ctx context.Context, o *raftv1.ContinueRollout) error {
	if err := c.require(rolesAdmin, "ContinueRollout"); err != nil {
		return err
	}
	state, _, err := activeRollout(ctx, c.apply, c.net.id, o.GetStartIndex())
	if err != nil {
		return err
	}
	if state != "halted" {
		return reject("rollout %d is %s, not halted", o.GetStartIndex(), state)
	}
	return c.exec(ctx, `UPDATE rollouts SET state = 'done', reason = 'continued by an admin' WHERE network_id = ?`, c.net.id)
}

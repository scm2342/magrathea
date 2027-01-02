package fsm

// The identity epoch (plan 77 §4.4, ADR-0104 item 5, questions 652, 653, 661). When the rows of a service are more
// than the limit, the leader submits START_IDENTITY_EPOCH for one group G. The state machine checks the condition with
// the state, not with the data of the leader: a false leader can start an epoch only under the same condition, and
// the effect is a renewal of the devices, never a group. The state machine gives the network the next epoch N and
// writes N into devices.identity_epoch of each device with an agent that keeps G; statemodel.Groups then adds
// mg:epoch-<N> to its certificate. The entry (identity_epochs) replaces the reductions of G with since_ms before its
// start in the configuration (statemodel.IdentityList), and it ends with the last of them. The time is always the
// time of the state.

import (
	"context"
	"database/sql"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// auditIdentityEpoch is the audit action of a new identity epoch (the actor is the node that submitted the command, the
// target is the group).
const auditIdentityEpoch = "identity.epoch"

// The condition of a new identity epoch (questions 652, 661; technical defaults of plan 77 §4.4).
const (
	// IdentityEpochMin: the reductions of the group after its last epoch that are always enough (a quarter of the
	// limit of 2,000 rows).
	IdentityEpochMin = 500
	// IdentityEpochSubjects: with more subjects with a reduction than this (half of the limit), the group with the most
	// reductions is enough also under IdentityEpochMin: groups just under IdentityEpochMin each can not keep a service
	// over the limit for days.
	IdentityEpochSubjects = 1000
	// identityEpochEveryMs: no second epoch of a group in this time (the time of the state).
	identityEpochEveryMs = 3600_000
)

// identityEpochCounts returns the reductions of each group of the devices that the next epoch of the group replaces:
// the group reductions of devices with since_ms from the start of the last epoch of the group (all when the group
// has no epoch) and before the time of the state t.
func identityEpochCounts(ctx context.Context, q querier, networkID string, t int64) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.group_name, count(*) FROM identity_reductions r
		WHERE r.subject_id LIKE 'dev\_%' ESCAPE '\' AND r.group_name <> '' AND r.group_name NOT LIKE 'host:%'
			AND r.since_ms < ?2 AND r.since_ms >= coalesce((SELECT max(e.started_ms) FROM identity_epochs e
				WHERE e.network_id = ?1 AND e.group_name = r.group_name), 0)
		GROUP BY r.group_name`, networkID, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var g string
		var n int
		if err := rows.Scan(&g, &n); err != nil {
			return nil, err
		}
		out[g] = n
	}
	return out, rows.Err()
}

// IdentityEpochRefusal returns the reason why the state machine refuses a new identity epoch of the group at the time
// of the state t ("": it accepts it). The leader calls it before it submits the command (the same check as the
// state machine, on its replica); the state machine calls it in the entry.
func IdentityEpochRefusal(ctx context.Context, q querier, networkID, group string, t int64) (string, error) {
	if pki.CheckGroupName(group) != nil {
		return "not a group of an admin", nil
	}
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM groups WHERE network_id = ? AND name = ?
		AND deleted_ms IS NULL`, networkID, group).Scan(&exists); err != nil {
		return "", err
	}
	if !exists {
		return "no such group", nil
	}
	var last sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT max(started_ms) FROM identity_epochs WHERE network_id = ? AND group_name = ?`,
		networkID, group).Scan(&last); err != nil {
		return "", err
	}
	if last.Valid && t < last.Int64+identityEpochEveryMs {
		return "an epoch of the group started in the last hour", nil
	}
	counts, err := identityEpochCounts(ctx, q, networkID, t)
	if err != nil {
		return "", err
	}
	n := counts[group]
	switch {
	case n == 0:
		return "no reduction of the group after its last epoch", nil
	case n >= IdentityEpochMin:
		return "", nil
	}
	for g, c := range counts {
		if c > n || (c == n && g < group) {
			return "fewer than 500 reductions of the group after its last epoch, and another group has more", nil
		}
	}
	var subjects int
	if err := q.QueryRowContext(ctx, `SELECT count(DISTINCT subject_id) FROM identity_reductions WHERE end_ms >= ?`, t).
		Scan(&subjects); err != nil {
		return "", err
	}
	if subjects <= IdentityEpochSubjects {
		return "fewer than 500 reductions of the group after its last epoch, and at most 1000 subjects with a reduction", nil
	}
	return "", nil
}

// identityEpochAgent is the condition of a device d with an agent (question 653): not an unmanaged device, not the
// device of a Kubernetes Service and not a workload instance (a server node is not in devices).
const identityEpochAgent = `d.id NOT IN (SELECT device_id FROM unmanaged_devices)
	AND d.id NOT IN (SELECT device_id FROM k8s_proxies WHERE device_id IS NOT NULL)
	AND d.id NOT IN (SELECT device_id FROM workload_instances)`

// identityEpochGroupOf is the condition "the device d has the group with the ID %s": of the device, of its owner or
// of its profile (as statemodel.Groups).
const identityEpochGroupOf = `(EXISTS (SELECT 1 FROM device_groups x WHERE x.device_id = d.id AND x.group_id = %s)
	OR EXISTS (SELECT 1 FROM user_groups x WHERE x.user_id = d.owner_user_id AND x.group_id = %s)
	OR EXISTS (SELECT 1 FROM profile_groups x WHERE x.profile_id = d.owner_profile_id AND x.group_id = %s))`

// applyStartIdentityEpoch is the node command START_IDENTITY_EPOCH (plan 77 §4.4): the leader starts an identity
// epoch of a group. The state machine checks the condition (IdentityEpochRefusal) with the time of the state T.
func applyStartIdentityEpoch(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.StartIdentityEpoch{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed StartIdentityEpoch")
	}
	if on, err := recorded(ctx, a, featureIdentityCert); err != nil {
		return err
	} else if !on {
		return reject("an identity epoch needs the feature %s", featureIdentityCert)
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	if err := a.notAhead(p.GetTimeMs()); err != nil {
		return err
	}
	t := identityTime(a)
	why, err := IdentityEpochRefusal(ctx, a.tx, net.id, p.GetGroup(), t)
	if err != nil {
		return err
	}
	if why != "" {
		return reject("an identity epoch of the group %q: %s", p.GetGroup(), why)
	}
	var groupID string
	if err := a.tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`,
		net.id, p.GetGroup()).Scan(&groupID); err != nil {
		return err
	}
	// The next epoch number: never a number of an earlier epoch (also of a removed entry, or of a device).
	var epoch int64
	if err := a.tx.QueryRowContext(ctx, `SELECT max(n.identity_epoch_last,
			coalesce((SELECT max(identity_epoch) FROM devices WHERE network_id = n.id), 0)) + 1
		FROM networks n WHERE n.id = ?`, net.id).Scan(&epoch); err != nil {
		return err
	}
	var reductions int // that the entry replaces
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM identity_reductions
		WHERE subject_id LIKE 'dev\_%' ESCAPE '\' AND group_name = ? AND since_ms < ?`, p.GetGroup(), t).Scan(&reductions); err != nil {
		return err
	}
	// The entry ends with the last reduction of the group that it replaces (since_ms before T), and not before one
	// hour: the rule "no second epoch of the group in one hour" reads the entries. An entry without a reduction to
	// replace is never in a configuration (statemodel.IdentityList).
	var end int64
	if err := a.tx.QueryRowContext(ctx, `SELECT max(coalesce(max(end_ms), 0), ?) FROM identity_reductions
		WHERE subject_id LIKE 'dev\_%' ESCAPE '\' AND group_name = ? AND since_ms < ?`, t+identityEpochEveryMs,
		p.GetGroup(), t).Scan(&end); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO identity_epochs VALUES (?, ?, ?, ?, ?)`, net.id, epoch,
		p.GetGroup(), t, end); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET identity_epoch_last = ? WHERE id = ?`, epoch, net.id); err != nil {
		return err
	}
	// Each device with an agent that keeps the group (its state does not matter: a device that becomes active again
	// keeps the epoch). A device keeps its largest epoch.
	res, err := a.tx.ExecContext(ctx, `UPDATE devices AS d SET identity_epoch = ?1
		WHERE d.network_id = ?2 AND coalesce(d.identity_epoch, 0) < ?1 AND `+identityEpochAgent+` AND `+
		sprintfGroupOf("?3"), epoch, net.id, groupID)
	if err != nil {
		return err
	}
	devices, err := res.RowsAffected()
	if err != nil {
		return err
	}
	// S-686: no person starts an epoch, so the state machine writes the record: the node, the group, the devices that
	// keep the group and renew, and the reductions that the entry replaces.
	return stateAudit(ctx, a, net.id, t, a.env.GetSigner(), auditIdentityEpoch, groupID, map[string]any{
		"group": p.GetGroup(), "epoch": epoch, "reductions": reductions, "devices": devices, "end_ms": end})
}

// sprintfGroupOf is identityEpochGroupOf with the group ID param.
func sprintfGroupOf(param string) string {
	return strings.ReplaceAll(identityEpochGroupOf, "%s", param)
}

// identityEpochJoin gives each dirty device with an agent the largest epoch of an entry of a group that it has now
// (plan 77 §4.4: a device that gets G while the entry is active gets N too). It runs in recordReductions, before the
// compare. It never makes an epoch smaller.
func identityEpochJoin(ctx context.Context, a *apply) error {
	var any bool
	if err := a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identity_epochs)`).Scan(&any); err != nil || !any {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `UPDATE devices AS d SET identity_epoch = (SELECT max(e.epoch) FROM identity_epochs e
			JOIN groups g ON g.network_id = e.network_id AND g.name = e.group_name AND g.deleted_ms IS NULL
			WHERE e.network_id = d.network_id AND `+sprintfGroupOf("g.id")+`)
		WHERE d.id IN (SELECT subject_id FROM identity_dirty) AND `+identityEpochAgent+`
			AND coalesce((SELECT max(e.epoch) FROM identity_epochs e
				JOIN groups g ON g.network_id = e.network_id AND g.name = e.group_name AND g.deleted_ms IS NULL
				WHERE e.network_id = d.network_id AND `+sprintfGroupOf("g.id")+`), 0) > coalesce(d.identity_epoch, 0)`)
	return err
}

// removeEndedIdentity removes the reductions and the epoch entries that ended at the time of the state t.
func removeEndedIdentity(ctx context.Context, a *apply, t int64) error {
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM identity_reductions WHERE end_ms < ?`, t); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `DELETE FROM identity_epochs WHERE end_ms < ?`, t)
	return err
}

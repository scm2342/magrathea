package fsm

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// epochCmd is START_IDENTITY_EPOCH of the node with the time ms.
func (n *identityNet) epochCmd(group string, ms int64) []byte {
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH,
		&raftv1.StartIdentityEpoch{Group: group, TimeMs: ms})
}

// fakeReductions writes k reductions of the group (of devices that are not in the state; "" for the whole subject)
// with the time since. They end in 30 days. A direct write: the condition of the epoch only reads the table.
func (n *identityNet) fakeReductions(group string, k int, since int64) {
	n.t.Helper()
	for range k {
		n.fakes++
		n.exec(`INSERT INTO identity_reductions VALUES (?, ?, ?, ?)`, fmt.Sprintf("dev_fake%06d", n.fakes), group, since,
			n.now+30*24*3600_000)
	}
}

// addUserV2 is addUser with a change set of version 2 (after the first one of the network), without a role.
func (n *identityNet) addUserV2(login string) party {
	t := n.t
	t.Helper()
	u := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: login, DisplayName: login}
	mustApply(t, n.apply(n.cs(ops(u, n.token("t-"+login, "user", u.Id, "auto", 1)))))
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	mustApply(t, n.apply(n.enroll("t-"+login, login+"-pc", func(p *raftv1.EnrollDevice) {
		p.SigningPubkey = key.Public().Key
		dev = p.DeviceId
	})))
	return party{u.Id, key, dev}
}

// epochOf returns the identity epoch of a device (0: none).
func (n *identityNet) epochOf(device string) int64 {
	n.t.Helper()
	var e sql.NullInt64
	if err := n.db.QueryRow(`SELECT identity_epoch FROM devices WHERE id = ?`, device).Scan(&e); err != nil {
		n.t.Fatal(err)
	}
	return e.Int64
}

// entry returns the epoch entry of the epoch number (ok false: none).
func (n *identityNet) entry(epoch int64) (group string, started, end int64, ok bool) {
	n.t.Helper()
	err := n.db.QueryRow(`SELECT group_name, started_ms, end_ms FROM identity_epochs WHERE epoch = ?`, epoch).
		Scan(&group, &started, &end)
	if err == sql.ErrNoRows {
		return "", 0, 0, false
	}
	if err != nil {
		n.t.Fatal(err)
	}
	return group, started, end, true
}

// TestIdentityEpochCondition (plan 77 §4.4, questions 652, 661): the state machine accepts a new epoch of a group only
// with at least 500 reductions of the group after its last epoch and no epoch of the group in the last hour; the time
// is the time of the state; a command with a time ahead or too old, of another key or before the gate is refused.
func TestIdentityEpochCondition(t *testing.T) {
	n := newIdentityNet(t)
	epoch := func(g string, ms int64) Result { return n.apply(n.epochCmd(g, ms)) }
	t0 := n.stateTime()

	// A false leader: too few reductions, a group that does not exist, a group of the system.
	n.fakeReductions("ops", 499, t0-1)
	wantReject(t, epoch("ops", n.now), "fewer than 500")
	wantReject(t, epoch("nope", n.now), "no such group")
	wantReject(t, epoch("mg:member", n.now), "not a group of an admin")
	// The time: ahead of the seal, or older than the time of the state minus the tolerance.
	n.fakeReductions("ops", 1, t0-1)
	wantReject(t, epoch("ops", n.now+timeToleranceMs+60_000), "more than the tolerance")
	wantReject(t, epoch("ops", t0-timeToleranceMs-60_000), "older than the time of the state")
	// Another key than the key of the node.
	other, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.nodeCommand(other, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH,
		&raftv1.StartIdentityEpoch{Group: "ops", TimeMs: n.now})), "signature")

	at := n.stateTime()
	mustApply(t, epoch("ops", n.now))
	g, started, end, ok := n.entry(1)
	if !ok || g != "ops" || started != at || end != n.now+30*24*3600_000 {
		t.Errorf("the entry: %q %d %d %v, want ops, the time of the state %d", g, started, end, ok, at)
	}
	if e := n.epochOf(n.bob.device); e != 1 {
		t.Errorf("the epoch of the keeper: %d", e)
	}
	// S-686: one audit line of the state machine, only for the accepted command.
	type line struct {
		Group      string `json:"group"`
		Epoch      int64  `json:"epoch"`
		Reductions int    `json:"reductions"`
		Devices    int64  `json:"devices"`
		EndMs      int64  `json:"end_ms"`
	}
	lines := func() (out []line) {
		t.Helper()
		rows, err := n.db.Query(`SELECT actor, target, time_ms, details FROM audit_events WHERE action = 'identity.epoch'
			ORDER BY seq`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var actor, target string
			var ms int64
			var raw []byte
			var l line
			if err := rows.Scan(&actor, &target, &ms, &raw); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &l); err != nil {
				t.Fatal(err)
			}
			if actor != n.nodeID() || target != n.ops.Id || ms < at {
				t.Errorf("the audit line: actor %s, target %s, time %d", actor, target, ms)
			}
			out = append(out, l)
		}
		return out
	}
	if got := lines(); len(got) != 1 || got[0] != (line{Group: "ops", Epoch: 1, Reductions: 500, Devices: 1, EndMs: end}) {
		t.Errorf("the audit lines after the first epoch: %+v", got)
	}
	// A second epoch of the group in the same hour, also with new reductions after the start.
	n.fakeReductions("ops", 600, started)
	n.tick(started + 30*60_000)
	wantReject(t, epoch("ops", n.now), "last hour")

	// After the hour: only the reductions after the start of the last epoch count.
	n.exec(`DELETE FROM identity_reductions WHERE since_ms >= ?`, started)
	n.tick(started + 3600_000 + 1)
	wantReject(t, epoch("ops", n.now), "no reduction of the group after its last epoch")
	n.fakeReductions("ops", 500, started)
	mustApply(t, epoch("ops", n.now))
	if g, _, _, ok := n.entry(2); !ok || g != "ops" || n.epochOf(n.bob.device) != 2 {
		t.Errorf("the second epoch: %q %v, the keeper %d", g, ok, n.epochOf(n.bob.device))
	}
	if got := lines(); len(got) != 2 || got[1].Epoch != 2 {
		t.Errorf("the audit lines after the second epoch: %+v", got)
	}
}

// TestIdentityEpochLargestGroup (question 661): under 500 reductions, the group with the most reductions (then by
// name) is accepted only when more than 1,000 subjects have a reduction that did not end.
func TestIdentityEpochLargestGroup(t *testing.T) {
	n := newIdentityNet(t)
	eng := n.group("eng")
	dev := n.group("dev")
	mustApply(t, n.apply(n.cs(ops(eng, dev))))
	t0 := n.stateTime()
	n.fakeReductions("eng", 300, t0-1)
	n.fakeReductions("dev", 300, t0-1)
	n.fakeReductions("ops", 200, t0-1)
	n.fakeReductions("", 300, t0-1) // whole subjects: 1,100 subjects
	wantReject(t, n.apply(n.epochCmd("ops", n.now)), "another group has more")
	wantReject(t, n.apply(n.epochCmd("eng", n.now)), "another group has more") // dev: the same count, the first name
	n.exec(`DELETE FROM identity_reductions WHERE group_name = '' AND subject_id IN (SELECT subject_id
		FROM identity_reductions WHERE group_name = '' LIMIT 200)`) // 900 subjects
	wantReject(t, n.apply(n.epochCmd("dev", n.now)), "at most 1000 subjects")
	n.fakeReductions("", 101, t0-1)
	mustApply(t, n.apply(n.epochCmd("dev", n.now)))
}

// TestIdentityEpochBeforeGate: without the gate services/identity-cert the state machine refuses an epoch.
func TestIdentityEpochBeforeGate(t *testing.T) {
	n := &identityNet{adminNet: newAdminNet(t)}
	n.oldNode(featureIdentityCert)
	wantReject(t, n.apply(n.epochCmd("ops", n.now)), featureIdentityCert)
}

// epochNet is an identityNet with an epoch 1 of ops: the keepers bob (device_groups), carol (user_groups) and kiosk (a
// device of the profile kiosk), an unmanaged device and a workload instance in ops (no epoch), and the device of the
// owner without ops.
type epochNet struct {
	*identityNet
	carol            party
	kiosk, unmanaged string
	workload         string
	started, end     int64
	workloadEpoch    int64 // the epoch of the workload instance after the start
}

func newEpochNet(t *testing.T) *epochNet {
	t.Helper()
	n := &epochNet{identityNet: newIdentityNet(t)}
	n.carol = n.addUserV2("carol")
	dave, eve := n.addUserV2("dave"), n.addUserV2("eve")
	prf := n.profile("kiosk", n.ops.Id)
	mustApply(t, n.apply(n.cs(ops(prf, n.token("kiosk token", "profile", prf.Id, "auto", 0),
		&raftv1.SetGroupMembers{GroupId: n.ops.Id, UserIds: []string{n.carol.user},
			DeviceIds: []string{n.bob.device, dave.device, eve.device}}))))
	mustApply(t, n.apply(n.enroll("kiosk token", "kiosk-1", nil)))
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'kiosk-1'`).Scan(&n.kiosk); err != nil {
		t.Fatal(err)
	}
	n.unmanaged, n.workload = dave.device, eve.device
	n.exec(`INSERT INTO unmanaged_devices VALUES (?, 86400000, 0, 172800000)`, n.unmanaged)
	n.exec(`INSERT INTO workload_classes (id, network_id, name, profile_id, max_instances, token_lifetime_ms, identity,
		state, created_ms, updated_ms) SELECT 'wlc_1', network_id, 'w', id, 10, 1000, 1, 'active', 1, 1 FROM profiles
		WHERE id = ?`, prf.Id)
	n.exec(`INSERT INTO workload_instances (device_id, class_id, name, keys, enrolled_ms) VALUES (?, 'wlc_1', 'i',
		'memory', 1)`, n.workload)
	n.fakeReductions("ops", 500, n.stateTime()-1)
	n.end = n.now + 30*24*3600_000
	mustApply(t, n.apply(n.epochCmd("ops", n.now)))
	_, n.started, _, _ = n.entry(1)
	// The instance is only for the start: the compiler refuses an instance without strict outbound.
	n.workloadEpoch = n.epochOf(n.workload)
	n.exec(`DELETE FROM workload_instances`)
	n.exec(`DELETE FROM workload_classes`)
	return n
}

// TestIdentityEpochDevices (plan 77 §4.4, question 653): only the devices with an agent that keep the group get the
// epoch, and statemodel.Groups gives them mg:epoch-<N>; a token entitlement has none; a device that gets the group
// during the entry gets the epoch; a later reduction of the group has its own time after the start; a device keeps its
// largest epoch; the entry ends with the last reduction that it replaces, and the end clears no epoch.
func TestIdentityEpochDevices(t *testing.T) {
	n := newEpochNet(t)
	for dev, want := range map[string]int64{n.bob.device: 1, n.carol.device: 1, n.kiosk: 1, n.unmanaged: 0,
		n.owner.device: 0} {
		if got := n.epochOf(dev); got != want {
			t.Errorf("the epoch of %s: %d, want %d", dev, got, want)
		}
	}
	if n.workloadEpoch != 0 {
		t.Errorf("the epoch of a workload instance: %d", n.workloadEpoch)
	}
	e, err := statemodel.Entitlement(ctx, n.db, n.bob.device)
	if err != nil || !slices.Contains(e.GetGroups(), "mg:epoch-1") {
		t.Errorf("the entitlement of a keeper: %v %v", e.GetGroups(), err)
	}
	if f := statemodel.IdentityFieldsOf(e); slices.Contains(f.GetGroups(), "mg:epoch-1") {
		t.Errorf("the epoch is an identity field: %v", f.GetGroups())
	}
	tok, err := column(ctx, n.db, `SELECT id FROM tokens WHERE profile_id IS NOT NULL`)
	if err != nil || len(tok) != 1 {
		t.Fatal(tok, err)
	}
	if e, err := statemodel.Entitlement(ctx, n.db, tok[0]); err != nil ||
		slices.ContainsFunc(e.GetGroups(), func(g string) bool { return strings.HasPrefix(g, "mg:epoch-") }) {
		t.Errorf("a token entitlement: %v %v", e.GetGroups(), err)
	}
	// The compiler model has no epoch group.
	model, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "home.internal", statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range model.Hosts {
		if slices.ContainsFunc(h.Groups, func(g string) bool { return strings.HasPrefix(g, "mg:epoch-") }) {
			t.Errorf("an epoch group in the model: %s %v", h.ID, h.Groups)
		}
	}

	// A device that gets the group during the entry.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{n.ops.Id}}))))
	if got := n.epochOf(n.owner.device); got != 1 {
		t.Errorf("a device that gets the group during the entry: %d", got)
	}
	// A later reduction of the group: its time is after the start (its own row, question 653).
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.ops.Id, UserIds: []string{n.carol.user},
		DeviceIds: []string{n.unmanaged, n.workload, n.owner.device}}))))
	var since int64
	if err := n.db.QueryRow(`SELECT since_ms FROM identity_reductions WHERE subject_id = ? AND group_name = 'ops'`,
		n.bob.device).Scan(&since); err != nil || since < n.started {
		t.Errorf("the later reduction of bob: %d (%v), the start %d", since, err, n.started)
	}
	if n.epochOf(n.bob.device) != 1 {
		t.Error("a reduction cleared the epoch")
	}

	// The largest epoch: an epoch 2 of eng (carol); the device of carol keeps 2 when it gets a group of the entry 1.
	eng := n.group("eng")
	mustApply(t, n.apply(n.cs(ops(eng, &raftv1.SetGroupMembers{GroupId: eng.Id, DeviceIds: []string{n.carol.device}}))))
	n.tick(n.started + 3600_000 + 1)
	n.fakeReductions("eng", 500, n.stateTime()-1)
	mustApply(t, n.apply(n.epochCmd("eng", n.now)))
	if got := n.epochOf(n.carol.device); got != 2 {
		t.Errorf("the epoch of carol after the epoch of eng: %d", got)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: eng.Id})))) // now only ops (the entry 1)
	if got := n.epochOf(n.carol.device); got != 2 {
		t.Errorf("a device lost its larger epoch: %d", got)
	}

	// The end: the last replaced reduction; after it the entries go, and no epoch is cleared.
	if _, _, end, _ := n.entry(1); end != n.end {
		t.Errorf("the end of the entry: %d, want %d", end, n.end)
	}
	n.tick(n.now + 31*24*3600_000)
	if c := count(t, n.db, "identity_epochs"); c != 0 {
		t.Errorf("%d entries after their ends", c)
	}
	if n.epochOf(n.kiosk) != 1 || n.epochOf(n.carol.device) != 2 {
		t.Errorf("an end cleared an epoch: %d %d", n.epochOf(n.kiosk), n.epochOf(n.carol.device))
	}
	// The next epoch has a new number (the entries are gone).
	n.fakeReductions("ops", 500, n.stateTime()-1)
	mustApply(t, n.apply(n.epochCmd("ops", n.now)))
	if g, _, _, ok := n.entry(3); !ok || g != "ops" {
		t.Errorf("the next epoch number: %q %v", g, ok)
	}
}

// TestIdentityEpochAnomaly (plan 77 §4.4, F13): recordAnomaly compares the epoch with the state at the time of the log
// line: a missing or lower epoch is not an anomaly; a higher epoch, or an epoch of a device without one, is.
func TestIdentityEpochAnomaly(t *testing.T) {
	n := newEpochNet(t)
	eng := n.group("eng")
	mustApply(t, n.apply(n.cs(ops(eng, &raftv1.SetGroupMembers{GroupId: eng.Id, UserIds: []string{n.carol.user},
		DeviceIds: []string{n.carol.device}}))))
	n.tick(n.started + 3600_000 + 1)
	n.fakeReductions("eng", 500, n.stateTime()-1)
	mustApply(t, n.apply(n.epochCmd("eng", n.now))) // carol: 2
	groupsOf := func(device string) []string {
		e, err := statemodel.Entitlement(ctx, n.db, device)
		if err != nil {
			t.Fatal(err)
		}
		return statemodel.WithoutEpochGroups(e.GetGroups())
	}
	fp := byte(0)
	logged := func(device string, extra ...string) string {
		t.Helper()
		fp++
		c := &raftv1.IssuedCert{Fingerprint: bytes.Repeat([]byte{fp}, 32), DeviceId: device, NodeId: n.nodeID(),
			Kind: "operational", Groups: append(groupsOf(device), extra...), NotBeforeMs: 1, NotAfterMs: 3600_000}
		mustApply(t, n.apply(n.issued(n.f.node, c)))
		var reason string
		_ = n.db.QueryRow(`SELECT reason FROM issue_anomalies WHERE fingerprint = ?`, c.GetFingerprint()).Scan(&reason)
		return reason
	}
	for _, c := range []struct {
		what, device string
		extra        []string
		anomaly      string
	}{
		{"no epoch", n.carol.device, nil, ""},
		{"a lower epoch", n.carol.device, []string{"mg:epoch-1"}, ""},
		{"the epoch of the state", n.carol.device, []string{"mg:epoch-2"}, ""},
		{"a higher epoch", n.carol.device, []string{"mg:epoch-3"}, "identity epoch 3"},
		{"an epoch of a device without one", n.owner.device, []string{"mg:epoch-1"}, "identity epoch 1"},
		{"two epochs", n.carol.device, []string{"mg:epoch-1", "mg:epoch-2"}, "not valid"},
		{"an epoch that is not a number", n.carol.device, []string{"mg:epoch-x"}, "not valid"},
	} {
		if got := logged(c.device, c.extra...); (c.anomaly == "") != (got == "") || !strings.Contains(got, c.anomaly) {
			t.Errorf("%s: the anomaly %q, want %q", c.what, got, c.anomaly)
		}
	}
}

// TestIdentityEpochEndAfterAnHour: the entry stays at least one hour after its start, also when its reductions end
// earlier: the rule "no second epoch of the group in one hour" reads the entries.
func TestIdentityEpochEndAfterAnHour(t *testing.T) {
	n := newIdentityNet(t)
	for i := range 500 {
		n.exec(`INSERT INTO identity_reductions VALUES (?, 'ops', ?, ?)`, fmt.Sprintf("dev_soon%06d", i),
			n.stateTime()-1, n.now+5*60_000)
	}
	mustApply(t, n.apply(n.epochCmd("ops", n.now)))
	_, started, end, _ := n.entry(1)
	if end != started+identityEpochEveryMs {
		t.Errorf("the end of the entry %d, want the start + 1 hour %d", end, started+identityEpochEveryMs)
	}
	n.tick(started + 30*60_000) // the reductions ended
	n.fakeReductions("ops", 500, n.stateTime()-1)
	wantReject(t, n.apply(n.epochCmd("ops", n.now)), "last hour")
}

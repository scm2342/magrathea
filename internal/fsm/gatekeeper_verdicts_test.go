package fsm

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// batchCmd is a GATEKEEPER_VERDICTS of the node with the batch, signed by key.
func (n *gkNet) batchCmd(key sign.Signer, b *signv1.GatekeeperVerdictBatch) []byte {
	n.t.Helper()
	s, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, b, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS,
		&raftv1.GatekeeperVerdicts{Batch: s})
}

// batch is a batch of the gatekeeper at the time t.
func (n *gkNet) batch(gk string, t int64, list ...*signv1.GatekeeperVerdict) *signv1.GatekeeperVerdictBatch {
	return &signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: n.f.payload.GetNetworkId(), GatekeeperId: gk, TimeMs: t,
		Verdicts: list}
}

// verdicts applies a batch of the gatekeeper with the next time (later than the last batch, at the time of the state).
func (n *gkNet) verdicts(gk string, key sign.Signer, list ...*signv1.GatekeeperVerdict) Result {
	n.t.Helper()
	return n.apply(n.batchCmd(key, n.batch(gk, n.nextTime(gk), list...)))
}

// nextTime is a time for the next batch of the gatekeeper.
func (n *gkNet) nextTime(gk string) int64 {
	n.t.Helper()
	var last int64
	if err := n.db.QueryRow(`SELECT last_time_ms FROM gatekeepers WHERE id = ?`, gk).Scan(&last); err != nil {
		n.t.Fatal(err)
	}
	return max(last+1, n.stateTime())
}

func restrictV(dev string) *signv1.GatekeeperVerdict {
	return &signv1.GatekeeperVerdict{DeviceId: dev, State: "restrict", Reason: "no-agent", Text: "The agent is missing."}
}

func okV(dev string) *signv1.GatekeeperVerdict {
	return &signv1.GatekeeperVerdict{DeviceId: dev, State: "ok"}
}

// result is the result of the last verdict of the gatekeeper for the device ("": no row).
func (n *gkNet) result(gk, dev string) string {
	var r string
	_ = n.db.QueryRow(`SELECT result FROM gatekeeper_verdicts WHERE gatekeeper_id = ? AND device_id = ?`, gk, dev).Scan(&r)
	return r
}

// hasCause reports whether the device has a row of the gatekeeper in device_restrictions.
func (n *gkNet) hasCause(gk, dev string) bool {
	var on bool
	_ = n.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM device_restrictions WHERE gatekeeper_id = ? AND device_id = ?)`, gk,
		dev).Scan(&on)
	return on
}

// auditLines returns the audit lines of the state machine with the action prefix "gatekeeper.".
func (n *gkNet) auditLines() []string {
	n.t.Helper()
	rows, err := column(ctx, n.db, `SELECT action || ' ' || actor || ' ' || target FROM audit_events
		WHERE action LIKE 'gatekeeper.%' ORDER BY seq`)
	if err != nil {
		n.t.Fatal(err)
	}
	return rows
}

// lastTime is the time of the last batch of the gatekeeper.
func (n *gkNet) lastTime(gk string) int64 {
	var last int64
	_ = n.db.QueryRow(`SELECT last_time_ms FROM gatekeepers WHERE id = ?`, gk).Scan(&last)
	return last
}

// TestGatekeeperVerdictChecks (plan 79 §4.3 items 1 to 3, R-6): a batch is refused as a whole, without a change of the
// state, for a false signature, the old key after a rotation, another network, another gatekeeper, an old or a
// repeated time, a time too old or too far in the future (the reason has the time of the state), a revoked or an
// expired gatekeeper, a device two times, and before the gate.
func TestGatekeeperVerdictChecks(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	other, otherKey := n.createGatekeeper("other", n.settings(n.managed))
	stranger, _, _ := sign.GenerateEd25519()
	mustApply(t, n.verdicts(gk, key, okV(n.carol.device)))
	last := n.lastTime(gk)
	now := n.stateTime()
	for _, c := range []struct {
		name string
		key  sign.Signer
		edit func(*signv1.GatekeeperVerdictBatch)
		want string
	}{
		{"a false signature", stranger, nil, "signature"},
		{"the key of another gatekeeper", otherKey, nil, "signature"},
		{"another network", key, func(b *signv1.GatekeeperVerdictBatch) { b.NetworkId = newID(t, ids.Network, n.f.now) },
			"another network"},
		{"another gatekeeper ID", key, func(b *signv1.GatekeeperVerdictBatch) { b.GatekeeperId = other }, "signature"},
		{"an unknown gatekeeper", key, func(b *signv1.GatekeeperVerdictBatch) {
			b.GatekeeperId = newID(t, ids.Gatekeeper, n.f.now)
		}, "no gatekeeper"},
		{"a repeated time", key, func(b *signv1.GatekeeperVerdictBatch) { b.TimeMs = last }, "not after the time of the last batch"},
		{"an older time", key, func(b *signv1.GatekeeperVerdictBatch) { b.TimeMs = last - 1 }, "is not after"},
		{"a time too old", key, func(b *signv1.GatekeeperVerdictBatch) { b.TimeMs = now - verdictPastMs - 60_000 },
			"the time of the state"},
		{"a time in the future", key, func(b *signv1.GatekeeperVerdictBatch) { b.TimeMs = now + timeToleranceMs + 60_000 },
			"not within 10 minutes of the time of the state"},
		{"no time", key, func(b *signv1.GatekeeperVerdictBatch) { b.TimeMs = 0 }, "no time"},
		{"version 2", key, func(b *signv1.GatekeeperVerdictBatch) { b.Version = 2 }, "version"},
		{"no entry", key, func(b *signv1.GatekeeperVerdictBatch) { b.Verdicts = nil }, "0 entries"},
		{"a device two times", key, func(b *signv1.GatekeeperVerdictBatch) {
			b.Verdicts = append(b.Verdicts, okV(n.carol.device))
		}, "more than one time"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := n.batch(gk, last+1, restrictV(n.carol.device))
			if c.edit != nil {
				c.edit(b)
			}
			wantReject(t, n.apply(n.batchCmd(c.key, b)), c.want)
			if n.hasCause(gk, n.carol.device) || n.lastTime(gk) != last {
				t.Errorf("a refused batch changed the state: cause %v, last time %d", n.hasCause(gk, n.carol.device),
					n.lastTime(gk))
			}
		})
	}
	// Too many entries.
	var many []*signv1.GatekeeperVerdict
	for i := range machine.MaxVerdicts + 1 {
		many = append(many, okV(fmt.Sprintf("dev_%026d", i)))
	}
	wantReject(t, n.apply(n.batchCmd(key, n.batch(gk, last+1, many...))), "1001 entries")
	// The old key after a rotation; the new key works, and the time of the last batch is the time of the state (S-666:
	// also when a wrong clock moved the time of the last batch).
	n.exec(`UPDATE gatekeepers SET last_time_ms = ? WHERE id = ?`, n.now+60*86400_000, gk)
	newKey, _, _ := sign.GenerateEd25519()
	mustApply(t, n.apply(n.cs(ops(&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: newKey.Public().Key}))))
	wantReject(t, n.verdicts(gk, key, restrictV(n.carol.device)), "signature")
	if got := n.lastTime(gk); got <= 0 || got > n.stateTime() {
		t.Errorf("the time of the last batch after the rotation: %d, the time of the state %d", got, n.stateTime())
	}
	mustApply(t, n.verdicts(gk, newKey, restrictV(n.carol.device)))
	// A revoked gatekeeper (its key is refused), an expired one.
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: other}))))
	wantReject(t, n.verdicts(other, otherKey, okV(n.carol.device)), "revoked")
	n.exec(`UPDATE gatekeepers SET expires_ms = ? WHERE id = ?`, n.stateTime()-1, gk)
	wantReject(t, n.verdicts(gk, newKey, okV(n.carol.device)), "expired")
}

// TestGatekeeperVerdictQuiet: in a quiet network the seals of the nodes can be days old, and a refused batch does not
// move them; only the voters sign the hourly step. A batch with the current time must apply: the window of the time
// compares with the seal of the entry too. A time that is wrong for both is still refused.
func TestGatekeeperVerdictQuiet(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	n.now += 5 * 86400_000
	n.exec(`UPDATE networks SET consent_step_ms = ?`, n.now-3600_000)
	if quiet := n.now - n.stateTime(); quiet < 4*86400_000 {
		t.Fatalf("the time of the state is not old: %d ms", quiet)
	}
	for _, off := range []int64{-3600_000, timeToleranceMs + 60_000} {
		wantReject(t, n.apply(n.batchCmd(key, n.batch(gk, n.now+off, restrictV(n.carol.device)))), "not within 10 minutes")
	}
	mustApply(t, n.apply(n.batchCmd(key, n.batch(gk, n.now+1000, restrictV(n.carol.device)))))
	if !n.hasCause(gk, n.carol.device) {
		t.Error("the restrict has no cause")
	}
}

// TestGatekeeperVerdictSealAhead (S-666): one server node with a seal time far ahead, and the holder of the key of the
// gatekeeper, can not move the time of the last batch ahead (each later batch, also each ok, would be refused), and
// the seal does not make the gatekeeper expire.
func TestGatekeeperVerdictSealAhead(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	before, now := n.lastTime(gk), n.now
	for _, d := range []int64{60 * 86400_000, 86400_000, 4 * 3600_000} {
		n.now = now + d
		wantReject(t, n.apply(n.batchCmd(key, n.batch(gk, n.now, okV(n.carol.device)))), "not within 10 minutes")
	}
	n.now = now + 100*86400_000 // the expiry is 90 days ahead
	wantReject(t, n.apply(n.batchCmd(key, n.batch(gk, now, okV(n.carol.device)))), "not within 10 minutes")
	if got := n.lastTime(gk); got != before {
		t.Fatalf("the time of the last batch: %d, want %d", got, before)
	}
	n.now = now
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
}

// TestGatekeeperVerdictGate: before the gate gatekeeper/verdicts the command is refused.
func TestGatekeeperVerdictGate(t *testing.T) {
	n := &gkNet{identityNet: &identityNet{adminNet: newAdminNet(t)}}
	n.oldNode(featureGatekeeper)
	key, _, _ := sign.GenerateEd25519()
	gk := newID(t, ids.Gatekeeper, n.f.now)
	wantReject(t, n.apply(n.batchCmd(key, n.batch(gk, n.stateTime(), restrictV(n.owner.device)))), featureGatekeeper)
}

// TestGatekeeperVerdictEntries (plan 79 §4.3 items 4 to 7, ADR-0105 items 2 and 3): the result of each entry in one
// batch with refused and applied entries; ok removes only the cause of the same gatekeeper, also outside the scope, and
// never the consent cause; a repeated state is idempotent (no audit line, no event); the audit lines and the events.
func TestGatekeeperVerdictEntries(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	other, otherKey := n.createGatekeeper("other", n.settings(n.managed))
	n.exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`)
	dave := n.addUserV2("dave")   // in the scope
	erin := n.addUserV2("erin")   // a gateway that entered the scope
	frank := n.addUserV2("frank") // a Kubernetes Service (no agent) in the scope
	mustApply(t, n.apply(n.cs(ops(n.route("lan", []string{"192.168.1.0/24"}, erin.device)))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dave.device, GroupIds: []string{n.managed}},
		&raftv1.SetDeviceGroups{DeviceId: erin.device, GroupIds: []string{n.managed}},
		&raftv1.SetDeviceGroups{DeviceId: frank.device, GroupIds: []string{n.managed}}))))
	n.k8sDevice(frank.device)
	bad := &signv1.GatekeeperVerdict{DeviceId: dave.device, State: "restrict", Reason: "Bad Reason"}
	res := n.verdicts(gk, key, restrictV(n.carol.device), restrictV(n.bob.device), restrictV(erin.device),
		restrictV(frank.device), restrictV(n.nodeID()), restrictV(newID(t, ids.Device, n.f.now)), bad)
	mustApply(t, res)
	for dev, want := range map[string]string{n.carol.device: machine.VerdictApplied, n.bob.device: machine.VerdictOutsideScope,
		erin.device: machine.VerdictCarriesTraffic, frank.device: machine.VerdictOutsideScope, n.nodeID(): "", dave.device: ""} {
		if got := n.result(gk, dev); got != want {
			t.Errorf("the result of %s: %q, want %q", dev, got, want)
		}
	}
	if !n.isRestricted(n.carol.device) || n.isRestricted(n.bob.device) || n.hasCause(gk, erin.device) ||
		n.hasCause(gk, frank.device) {
		t.Fatal("the causes after the first batch")
	}
	if got := n.events(EventGatekeeperRestricted); got != 1 {
		t.Errorf("gatekeeper.restricted events: %d", got)
	}
	var objects string
	_ = n.db.QueryRow(`SELECT objects FROM webhook_events WHERE kind = ?`, EventGatekeeperRestricted).Scan(&objects)
	var objs []WebhookObject
	if err := json.Unmarshal([]byte(objects), &objs); err != nil || len(objs) != 2 || objs[0].ID != gk ||
		objs[1].ID != n.carol.device {
		t.Errorf("the objects of the event: %s %v", objects, err)
	}
	lines := n.auditLines()
	if want := []string{"gatekeeper.restricted " + gk + " " + n.carol.device}; !slices.Equal(lines, want) {
		t.Errorf("the audit lines:\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	var details string
	_ = n.db.QueryRow(`SELECT details FROM audit_events WHERE action = 'gatekeeper.restricted'`).Scan(&details)
	if !strings.Contains(details, `"kind":"gatekeeper"`) || !strings.Contains(details, `"gatekeeper":"wonko"`) {
		t.Errorf("the details of the audit line: %s", details)
	}
	// Idempotent: the same batch again (a later time) gives no audit line and no event.
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device), restrictV(n.bob.device)))
	if n.result(gk, n.carol.device) != machine.VerdictUnchanged || len(n.auditLines()) != len(lines) ||
		n.events(EventGatekeeperRestricted) != 1 {
		t.Errorf("a repeated state: %s, %d audit lines, %d events", n.result(gk, n.carol.device), len(n.auditLines()),
			n.events(EventGatekeeperRestricted))
	}
	// A new text changes the cause (an audit line, no event).
	v := restrictV(n.carol.device)
	v.Text = "The disk is not encrypted."
	mustApply(t, n.verdicts(gk, key, v))
	var text string
	_ = n.db.QueryRow(`SELECT text FROM device_restrictions WHERE device_id = ?`, n.carol.device).Scan(&text)
	if text != v.Text || n.result(gk, n.carol.device) != machine.VerdictApplied || n.events(EventGatekeeperRestricted) != 1 {
		t.Errorf("a new text: %q %s", text, n.result(gk, n.carol.device))
	}
	// The cause of another gatekeeper and the consent cause: ok of wonko ends neither.
	mustApply(t, n.verdicts(other, otherKey, restrictV(n.carol.device)))
	mustApply(t, n.verdicts(gk, key, okV(n.carol.device)))
	if n.hasCause(gk, n.carol.device) || !n.hasCause(other, n.carol.device) || !n.isRestricted(n.carol.device) {
		t.Error("ok ended the cause of another gatekeeper")
	}
	if n.events(EventGatekeeperReleased) != 1 {
		t.Errorf("gatekeeper.released events: %d", n.events(EventGatekeeperReleased))
	}
	mustApply(t, n.verdicts(other, otherKey, okV(n.carol.device)))
	n.exec(`UPDATE devices SET consent_restricted_ms = 1 WHERE id = ?`, n.carol.device)
	mustApply(t, n.verdicts(gk, key, okV(n.carol.device)))
	if !n.isRestricted(n.carol.device) {
		t.Error("ok ended the consent cause")
	}
	n.exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, n.carol.device)
	// ok for a device that left the scope deletes the row of the gatekeeper (G-04). The brake of a scope of two devices
	// permits one new cause in 72 hours (TestGatekeeperBrakeWindow): its count starts again here.
	n.exec(`DELETE FROM gatekeeper_restricts`)
	mustApply(t, n.verdicts(gk, key, restrictV(dave.device)))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dave.device}))))
	if !n.hasCause(gk, dave.device) || n.isRestricted(dave.device) {
		t.Fatal("a device outside the scope")
	}
	mustApply(t, n.verdicts(gk, key, okV(dave.device)))
	if n.hasCause(gk, dave.device) || n.result(gk, dave.device) != machine.VerdictApplied {
		t.Errorf("ok outside the scope: %v %s", n.hasCause(gk, dave.device), n.result(gk, dave.device))
	}
	// A paused gatekeeper records a restrict without a cause; its ok applies.
	mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
	if n.result(gk, n.carol.device) != machine.VerdictRecorded || n.hasCause(gk, n.carol.device) {
		t.Errorf("a paused gatekeeper: %s", n.result(gk, n.carol.device))
	}
}

// k8sDevice marks the device as the device of a Kubernetes Service (a row of k8s_proxies; no agent).
func (n *gkNet) k8sDevice(dev string) {
	n.t.Helper()
	conn, err := n.db.Conn(ctx)
	if err != nil {
		n.t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, `INSERT INTO k8s_proxies (publication_id, replica, network_id, name,
		host_number, device_id) SELECT 'k8p_x', 0, network_id, 'proxy', 16, id FROM devices WHERE id = '` + dev + `'`,
		`PRAGMA foreign_keys = ON`} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			n.t.Fatal(err)
		}
	}
}

// TestGatekeeperVerdictForm (plan 79 §4.3 item 4): the form of each entry; an invalid entry is skipped, the others
// apply.
func TestGatekeeperVerdictForm(t *testing.T) {
	const at = 1_000_000
	for _, c := range []struct {
		v    *signv1.GatekeeperVerdict
		want string
	}{
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "no-agent"}, ""},
		{&signv1.GatekeeperVerdict{State: "ok"}, ""},
		{&signv1.GatekeeperVerdict{State: "ok", Reason: "compliant", Text: "Thank you."}, ""},
		{&signv1.GatekeeperVerdict{State: "suspend", Reason: "x"}, "invalid-state"},
		{&signv1.GatekeeperVerdict{State: "restrict"}, "invalid-reason"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: strings.Repeat("a", 33)}, "invalid-reason"},
		{&signv1.GatekeeperVerdict{State: "ok", Reason: "Not_Valid"}, "invalid-reason"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", Text: strings.Repeat("é", 201)}, "invalid-text"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", Text: "two\nlines"}, "invalid-text"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", Text: "bidi \u202e"}, "invalid-text"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", EndMs: at}, "invalid-end"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", EndMs: at + machine.MaxVerdictEndMs + 1}, "invalid-end"},
		{&signv1.GatekeeperVerdict{State: "restrict", Reason: "x", EndMs: at + machine.MaxVerdictEndMs}, ""},
	} {
		if got := machine.CheckVerdict(c.v, at); got != c.want {
			t.Errorf("%v: %q, want %q", c.v, got, c.want)
		}
	}
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	mustApply(t, n.verdicts(gk, key, &signv1.GatekeeperVerdict{DeviceId: n.owner.device, State: "restrict"},
		restrictV(n.carol.device)))
	if n.result(gk, n.owner.device) != "" || n.result(gk, n.carol.device) != machine.VerdictApplied {
		t.Error("an invalid entry")
	}
}

// TestGatekeeperLastOwner (plan 79 §4.3, G-09): a restrict of the last device of the active owners is recorded with the
// result last-owner and gives no cause; the step writes the cause when another owner has a free device. The end of a
// verdict ends the cause in the step.
func TestGatekeeperLastOwner(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{n.managed}}))))
	mustApply(t, n.verdicts(gk, key, restrictV(n.owner.device), restrictV(n.carol.device)))
	if n.result(gk, n.owner.device) != machine.VerdictLastOwner || n.hasCause(gk, n.owner.device) || n.isRestricted(n.owner.device) {
		t.Fatalf("the last device of an owner: %s", n.result(gk, n.owner.device))
	}
	if n.result(gk, n.carol.device) != machine.VerdictApplied {
		t.Fatalf("a device of a member: %s", n.result(gk, n.carol.device))
	}
	// The step: still the last one.
	step := n.stateTime() + 3600_000
	n.tick(step)
	mustApply(t, n.apply(n.consentStep(step)))
	if n.hasCause(gk, n.owner.device) {
		t.Fatal("the step restricted the last device of the owners")
	}
	// A second owner with a device: the next step writes the cause (the count of the brake starts again: a scope of two
	// devices permits one new cause in 72 hours).
	n.exec(`DELETE FROM gatekeeper_restricts`)
	erin := n.addUserV2("erin")
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetUserRoles{UserId: erin.user, Roles: []string{"owner"}},
		&raftv1.SetUserState{UserId: erin.user, State: "active"}))))
	step += 3600_000
	n.tick(step)
	mustApply(t, n.apply(n.consentStep(step)))
	if !n.hasCause(gk, n.owner.device) || n.result(gk, n.owner.device) != machine.VerdictApplied || !n.isRestricted(n.owner.device) {
		t.Fatalf("the step after a second owner: %s", n.result(gk, n.owner.device))
	}
	if lines := n.auditLines(); lines[len(lines)-1] != "gatekeeper.restricted "+gk+" "+n.owner.device {
		t.Errorf("the audit line of the step: %v", lines)
	}
	// erin's device is now the last free one: a restrict of it is last-owner.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: erin.device, GroupIds: []string{n.managed}}))))
	mustApply(t, n.verdicts(gk, key, restrictV(erin.device)))
	if n.result(gk, erin.device) != machine.VerdictLastOwner {
		t.Errorf("the last free device of the owners: %s", n.result(gk, erin.device))
	}

	// The end of a verdict: the step after the end removes the cause.
	v := restrictV(n.carol.device)
	v.EndMs = n.nextTime(gk) + 3600_000
	mustApply(t, n.verdicts(gk, key, v))
	if !n.hasCause(gk, n.carol.device) {
		t.Fatal("a verdict with an end")
	}
	released := n.events(EventGatekeeperReleased)
	step += 3 * 3600_000
	n.tick(step)
	mustApply(t, n.apply(n.consentStep(step)))
	if n.hasCause(gk, n.carol.device) || n.isRestricted(n.carol.device) || n.result(gk, n.carol.device) != machine.VerdictEnded {
		t.Errorf("the end of a verdict: cause %v, result %s", n.hasCause(gk, n.carol.device), n.result(gk, n.carol.device))
	}
	_ = released // the network has no webhook: no event
}

// FuzzGatekeeperBatch (plan 79 §5 step c): a body of a batch with a valid signature of the gatekeeper never stops the
// state machine; it is applied or refused.
func FuzzGatekeeperBatch(f *testing.F) {
	n := newGkNet(f)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	for _, b := range []*signv1.GatekeeperVerdictBatch{
		n.batch(gk, n.stateTime(), restrictV(n.carol.device)),
		n.batch(gk, n.stateTime()+1, okV(n.carol.device), restrictV(n.owner.device)),
		n.batch(gk, n.stateTime()+2, &signv1.GatekeeperVerdict{DeviceId: n.carol.device, State: "restrict", Reason: "x",
			EndMs: n.stateTime() + 10}),
	} {
		raw, _ := proto.Marshal(b)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		n.t = t
		s, err := sign.Sign(sign.PurposeGatekeeperVerdict, body, key)
		if err != nil {
			t.Fatal(err)
		}
		entry := n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS,
			&raftv1.GatekeeperVerdicts{Batch: s})
		n.index++
		if _, err := n.m.Apply(ctx, n.index, 1, entry); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	})
}

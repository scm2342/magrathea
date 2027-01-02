package fsm

import (
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// fleet adds count active devices of carol in the group managed and returns their IDs (direct rows: an enrollment of
// each one takes too long). The first entry after it marks them in the parity hook.
func (n *gkNet) fleet(count int) []string {
	n.t.Helper()
	var first int
	if err := n.db.QueryRow(`SELECT coalesce(max(host_number), 0) + 1000 FROM devices`).Scan(&first); err != nil {
		n.t.Fatal(err)
	}
	n.exec(`WITH RECURSIVE c(i) AS (SELECT ?1 UNION ALL SELECT i + 1 FROM c WHERE i < ?1 + ?2 - 1)
		INSERT INTO devices (id, network_id, name, owner_user_id, state, nebula_pubkey, signing_pubkey, signing_key_id,
			key_epoch, host_number, ip4, ip6, created_ms)
		SELECT printf('dev_%026d', i), (SELECT id FROM networks), 'f' || i, ?3, 'active', randomblob(32), randomblob(32),
			randomblob(16), 0, i, '10.87.' || (i / 256) || '.' || (i % 256), printf('fd12:3456:789a::%x', i), ?4 FROM c`,
		first, count, n.carol.user, n.now)
	n.exec(`INSERT INTO ip_allocations (network_id, host_number, device_id) SELECT network_id, host_number, id FROM devices
		WHERE host_number >= ?`, first)
	n.exec(`INSERT INTO device_groups (device_id, group_id) SELECT id, ? FROM devices WHERE host_number >= ?`, n.managed,
		first)
	out, err := column(ctx, n.db, `SELECT id FROM devices WHERE host_number >= ? ORDER BY id`, first)
	if err != nil {
		n.t.Fatal(err)
	}
	return out
}

// webhook turns the webhook of the network on (all events).
func (n *gkNet) webhook() {
	n.exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`)
}

// step applies a consent step at the time ms (the time of the state moves first).
func (n *gkNet) step(ms int64) {
	n.t.Helper()
	n.tick(ms)
	mustApply(n.t, n.apply(n.consentStep(ms)))
}

func (n *gkNet) braked(gk string) (braked, stopped bool) {
	_ = n.db.QueryRow(`SELECT braked_ms IS NOT NULL, required_stopped_ms IS NOT NULL FROM gatekeepers WHERE id = ?`, gk).
		Scan(&braked, &stopped)
	return braked, stopped
}

func (n *gkNet) held(gk string) []string {
	n.t.Helper()
	out, err := column(ctx, n.db, `SELECT device_id FROM gatekeeper_held WHERE gatekeeper_id = ? ORDER BY device_id`, gk)
	if err != nil {
		n.t.Fatal(err)
	}
	return out
}

func (n *gkNet) restricts(gk string) int {
	var c int
	_ = n.db.QueryRow(`SELECT count(*) FROM gatekeeper_restricts WHERE gatekeeper_id = ?`, gk).Scan(&c)
	return c
}

func restrictAll(devs []string) []*signv1.GatekeeperVerdict {
	out := make([]*signv1.GatekeeperVerdict, 0, len(devs))
	for _, d := range devs {
		out = append(out, restrictV(d))
	}
	return out
}

// TestGatekeeperBrakeLimits (plan 79 §4.5, questions 665 and 672): the two limits of a gatekeeper for the scope size.
func TestGatekeeperBrakeLimits(t *testing.T) {
	g := func(count, percent, wcount, wpercent int64) *gatekeeperRow {
		return &gatekeeperRow{gatekeeperSettings: gatekeeperSettings{brakeCount: count, brakePercent: percent,
			windowCount: wcount, windowPercent: wpercent}}
	}
	for _, c := range []struct {
		name         string
		g            *gatekeeperRow
		scope        int64
		hour, window int64
	}{
		{"the defaults, a scope of 100", g(10, 2, 30, 5), 100, 10, 30},
		{"the percent of one hour", g(10, 20, 30, 5), 1000, 200, 50},
		{"the percent of 72 hours", g(10, 2, 30, 10), 1000, 20, 100},
		{"a scope of 10: half of it", g(10, 2, 30, 5), 10, 10, 5},
		{"a scope of 1 permits 1", g(10, 2, 30, 5), 1, 10, 1},
		{"an empty scope", g(10, 2, 30, 5), 0, 10, 1},
		{"the cap of 500", g(100, 20, 500, 50), 5000, 1000, maxBrakeWindow},
	} {
		if h, w := brakeLimits(c.g, c.scope); h != c.hour || w != c.window {
			t.Errorf("%s: %d and %d, want %d and %d", c.name, h, w, c.hour, c.window)
		}
	}
}

// TestGatekeeperBrakeHour (plan 79 §4.5, R-4): the limit of one hour at the count and at the percent; the held
// entries, the alert one time, the audit line; ok during the brake; drop and apply end the brake.
func TestGatekeeperBrakeHour(t *testing.T) {
	t.Run("count", func(t *testing.T) {
		n := newGkNet(t)
		n.webhook()
		fleet := n.fleet(40) // 41 devices in the scope: the limit of 72 hours is 20
		s := n.settings(n.managed)
		s.BrakeCount, s.BrakePercent = 3, 0
		gk, key := n.createGatekeeper("wonko", s)
		res := n.verdicts(gk, key, restrictV(fleet[0]), restrictV(fleet[1]), restrictV(fleet[2]), restrictV(fleet[3]),
			restrictV(fleet[4]))
		mustApply(t, res)
		for i, want := range []string{machine.VerdictApplied, machine.VerdictApplied, machine.VerdictApplied,
			machine.VerdictHeld, machine.VerdictHeld} {
			if got := n.result(gk, fleet[i]); got != want {
				t.Errorf("entry %d: %q, want %q", i, got, want)
			}
		}
		if braked, stopped := n.braked(gk); !braked || stopped {
			t.Fatalf("the brake: %v, stopped %v", braked, stopped)
		}
		if n.isRestricted(fleet[3]) || !n.isRestricted(fleet[2]) || n.restricts(gk) != 3 {
			t.Fatalf("the held entries restricted a device, or the count is %d", n.restricts(gk))
		}
		if got := n.events(EventGatekeeperBrake); got != 1 {
			t.Errorf("alert.gatekeeper_brake: %d events", got)
		}
		var details string
		if err := n.db.QueryRow(`SELECT details FROM audit_events WHERE action = ?`, auditGatekeeperBrake).
			Scan(&details); err != nil || !strings.Contains(details, `"hour_limit":3`) {
			t.Errorf("the audit line of the brake: %q %v", details, err)
		}
		// During the brake each new restrict is held, also after the hour; no second alert.
		n.tick(n.now + 2*3600_000)
		mustApply(t, n.verdicts(gk, key, restrictV(fleet[5])))
		if n.result(gk, fleet[5]) != machine.VerdictHeld || n.events(EventGatekeeperBrake) != 1 {
			t.Errorf("a restrict during the brake: %s, %d alerts", n.result(gk, fleet[5]), n.events(EventGatekeeperBrake))
		}
		// ok applies during the brake and deletes a held entry.
		mustApply(t, n.verdicts(gk, key, okV(fleet[0]), okV(fleet[4])))
		if n.isRestricted(fleet[0]) || slices.Contains(n.held(gk), fleet[4]) {
			t.Error("ok during the brake")
		}
		// Drop: the held entries go, the brake ends, the results are dropped.
		if r := n.risk(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk})); r != RiskLow {
			t.Errorf("the class of a drop: %v", r)
		}
		mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}))))
		if braked, _ := n.braked(gk); braked || len(n.held(gk)) != 0 || n.isRestricted(fleet[3]) ||
			n.result(gk, fleet[3]) != machine.VerdictDropped {
			t.Fatalf("the drop: braked %v, held %v, result %s", braked, n.held(gk), n.result(gk, fleet[3]))
		}
		wantReject(t, n.apply(n.csBad(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}))), "no brake")
		// Apply: a new brake, then the held entries become causes (counted), and the brake ends.
		mustApply(t, n.verdicts(gk, key, restrictV(fleet[6]), restrictV(fleet[7]), restrictV(fleet[8]),
			restrictV(fleet[9])))
		if n.result(gk, fleet[9]) != machine.VerdictHeld || n.events(EventGatekeeperBrake) != 2 {
			t.Fatalf("the second brake: %s", n.result(gk, fleet[9]))
		}
		if r := n.risk(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk, Apply: true})); r != RiskHigh {
			t.Errorf("the class of an apply: %v", r)
		}
		before := n.restricts(gk)
		mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk, Apply: true}))))
		if braked, _ := n.braked(gk); braked || !n.isRestricted(fleet[9]) || n.result(gk, fleet[9]) != machine.VerdictApplied ||
			n.restricts(gk) != before+1 {
			t.Fatalf("the apply: braked %v, result %s, count %d", braked, n.result(gk, fleet[9]), n.restricts(gk))
		}
	})
	t.Run("percent", func(t *testing.T) {
		n := newGkNet(t)
		fleet := n.fleet(49) // 50 devices: 10 percent is 5
		s := n.settings(n.managed)
		s.BrakeCount, s.BrakePercent = 1, 10
		gk, key := n.createGatekeeper("wonko", s)
		mustApply(t, n.verdicts(gk, key, restrictAll(fleet[:6])...))
		if n.result(gk, fleet[4]) != machine.VerdictApplied || n.result(gk, fleet[5]) != machine.VerdictHeld {
			t.Errorf("the percent of one hour: %s %s", n.result(gk, fleet[4]), n.result(gk, fleet[5]))
		}
	})
}

// risk is the class of the operations in the review of the owner.
func (n *gkNet) risk(list []*raftv1.Operation) Risk {
	n.t.Helper()
	rv, err := Preview(ctx, n.db, n.owner.user, list, n.now)
	if err != nil {
		n.t.Fatal(err)
	}
	return rv.Risk
}

// TestGatekeeperBrakeWindow (plan 79 §4.5, question 665): a slow drain of 10 each hour stops at the limit of 72 hours;
// a scope of 10 stops at 5; a scope of 1 permits 1; the limit of the network (question 672); the rows older than 72
// hours do not count.
func TestGatekeeperBrakeWindow(t *testing.T) {
	t.Run("slow drain", func(t *testing.T) {
		n := newGkNet(t)
		fleet := n.fleet(40) // 41 devices: min(500, 20, 30) = 20
		gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
		mustApply(t, n.verdicts(gk, key, restrictAll(fleet[0:10])...))
		n.tick(n.now + 3600_000 + 1000)
		mustApply(t, n.verdicts(gk, key, restrictAll(fleet[10:20])...))
		if n.restricts(gk) != 20 {
			t.Fatalf("two hours of 10: %d causes", n.restricts(gk))
		}
		n.tick(n.now + 3600_000 + 1000)
		mustApply(t, n.verdicts(gk, key, restrictV(fleet[20])))
		if n.result(gk, fleet[20]) != machine.VerdictHeld {
			t.Fatalf("the 21st cause in 72 hours: %s", n.result(gk, fleet[20]))
		}
		// After 72 hours the old rows do not count (a drop ends the brake).
		mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}))))
		n.tick(n.now + brakeWindowMs)
		mustApply(t, n.verdicts(gk, key, restrictV(fleet[21])))
		if n.result(gk, fleet[21]) != machine.VerdictApplied || n.restricts(gk) != 1 {
			t.Errorf("after 72 hours: %s, %d rows", n.result(gk, fleet[21]), n.restricts(gk))
		}
	})
	t.Run("a scope of 10", func(t *testing.T) {
		n := newGkNet(t)
		fleet := n.fleet(9)
		gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
		mustApply(t, n.verdicts(gk, key, restrictAll(fleet[:6])...))
		if n.result(gk, fleet[4]) != machine.VerdictApplied || n.result(gk, fleet[5]) != machine.VerdictHeld {
			t.Errorf("a scope of 10: %s %s", n.result(gk, fleet[4]), n.result(gk, fleet[5]))
		}
		// The apply over the limit of 72 hours needs an owner: two admins do not apply it.
		dave := n.addUserV2("dave")
		mustApply(t, n.apply(n.cs(ops(&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"admin"}},
			&raftv1.SetUserState{UserId: dave.user, State: "active"}, &raftv1.SetUserState{UserId: n.bob.user,
				State: "active"}))))
		apply := ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk, Apply: true})
		rv, err := Preview(ctx, n.db, n.bob.user, apply, n.now)
		if err != nil || !slices.Contains(rv.Warnings, gatekeeperOwnerWarning) {
			t.Fatalf("the review of an apply over the limit: %v %v", rv, err)
		}
		data, id := n.propose(n.bob, apply, v2{stepUp: true})
		mustApply(t, n.apply(data))
		mustApply(t, n.apply(n.decide(dave, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
		if n.state(id) != "proposed" {
			t.Fatalf("an apply over the limit by two admins: %s", n.state(id))
		}
		mustApply(t, n.apply(n.decide(n.owner, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
		if n.state(id) != "applied" || !n.isRestricted(fleet[5]) {
			t.Fatalf("with an owner: %s", n.state(id))
		}
	})
	t.Run("a scope of 1", func(t *testing.T) {
		n := newGkNet(t)
		gk, key := n.createGatekeeper("wonko", n.settings(n.managed)) // only carol
		mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
		mustApply(t, n.verdicts(gk, key, okV(n.carol.device)))
		mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
		if n.result(gk, n.carol.device) != machine.VerdictHeld || n.isRestricted(n.carol.device) {
			t.Errorf("a scope of 1 permits 1 in 72 hours: %s", n.result(gk, n.carol.device))
		}
		// A drop is no larger power: no owner is necessary (the rule reads the state before).
		if gatekeeperOwnerNeeded(ctx, n.db, n.f.payload.GetNetworkId(),
			ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}), n.now) {
			t.Error("a drop needs an owner")
		}
	})
	t.Run("the network", func(t *testing.T) {
		n := newGkNet(t)
		fleet := n.fleet(9)
		other, _ := n.createGatekeeper("other", n.settings(n.managed))
		gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
		n.exec(`WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?)
			INSERT INTO gatekeeper_restricts SELECT ?, 'dev_x' || i, ? FROM c`, networkBrakeLimit, other, n.now)
		mustApply(t, n.verdicts(gk, key, restrictV(fleet[0])))
		if n.result(gk, fleet[0]) != machine.VerdictHeld {
			t.Errorf("the limit of the network: %s", n.result(gk, fleet[0]))
		}
	})
}

// TestGatekeeperRequiredMode (plan 79 §4.6, R-8): the notice time and the cause missing after the grace period; a fresh
// ok ends it; a brake by missing stops the mode required until the resume; a new device is restricted until its first
// ok and is not counted; the join grace; a device that enters the scope by a group change.
func TestGatekeeperRequiredMode(t *testing.T) {
	n := newGkNet(t)
	n.webhook()
	fleet := n.fleet(5) // 6 devices: the limit of 72 hours is 3
	s := n.settings(n.managed)
	s.Mode, s.FreshMs, s.GraceMs = "required", 3600_000, 86400_000
	gk, key := n.createGatekeeper("wonko", s)
	start := n.now
	for _, d := range append([]string{n.carol.device}, fleet...) {
		if n.isRestricted(d) {
			t.Fatalf("the start of the mode restricted %s", d)
		}
	}
	// Before the end of the grace period: no cause.
	n.step(start + 3600_000 + 86400_000 - 60_000)
	if count(t, n.db, "device_restrictions") != 0 {
		t.Fatal("a cause before the end of the grace period")
	}
	// A fresh ok of carol and fleet[0]; after the deadline the others get missing, through the brake (3 in 72 hours):
	// the 4th is held, and the mode required stops.
	mustApply(t, n.verdicts(gk, key, okV(n.carol.device), okV(fleet[0])))
	n.step(start + 3600_000 + 86400_000 + 3600_000)
	var missing []string
	for _, d := range fleet {
		var cause string
		_ = n.db.QueryRow(`SELECT cause FROM device_restrictions WHERE device_id = ?`, d).Scan(&cause)
		if cause == causeMissing {
			missing = append(missing, d)
		}
	}
	if len(missing) != 3 || n.isRestricted(n.carol.device) || n.isRestricted(fleet[0]) {
		t.Fatalf("the cause missing after the deadline: %v", missing)
	}
	if braked, stopped := n.braked(gk); !braked || !stopped || len(n.held(gk)) != 1 {
		t.Fatalf("a brake by missing: braked %v, stopped %v, held %v", braked, stopped, n.held(gk))
	}
	// A fresh ok ends missing at once.
	mustApply(t, n.verdicts(gk, key, okV(missing[0])))
	if n.isRestricted(missing[0]) {
		t.Error("a fresh ok did not end missing")
	}
	// The mode is stopped: the next step writes no cause, and a new device has no computed cause.
	n.step(n.now + 3600_000)
	erin := n.joinScope("erin")
	if n.isRestricted(erin) {
		t.Error("the stopped mode restricted a new device")
	}
	// The resume starts the mode again (pending for the devices without a row): no cause at once.
	mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk}))))
	if _, stopped := n.braked(gk); stopped || n.isRestricted(erin) {
		t.Fatalf("the resume: stopped %v, erin restricted %v", stopped, n.isRestricted(erin))
	}
	// A new device after the resume: restricted until its first ok, not counted.
	before := n.restricts(gk)
	frank := n.joinScope("frank")
	if !n.isRestricted(frank) || n.restricts(gk) != before {
		t.Fatalf("a new device: restricted %v, count %d (before %d)", n.isRestricted(frank), n.restricts(gk), before)
	}
	mustApply(t, n.verdicts(gk, key, okV(frank)))
	if n.isRestricted(frank) {
		t.Error("the first ok of a new device")
	}
	// A device that enters the scope by a group change: restricted at once (no join grace after a group change).
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.ops.Id,
		n.managed}}))))
	if !n.isRestricted(n.bob.device) {
		t.Error("a device that entered the scope")
	}
}

// joinScope enrolls a device of a new user of the group managed and returns its ID.
func (n *gkNet) joinScope(login string) string {
	n.t.Helper()
	u := &raftv1.CreateUser{Id: newID(n.t, ids.User, n.f.now), Login: login, DisplayName: login}
	mustApply(n.t, n.apply(n.cs(ops(u, n.token("t-"+login, "user", u.Id, "auto", 1),
		&raftv1.SetUserState{UserId: u.Id, State: "active"}))))
	old, _ := column(ctx, n.db, `SELECT user_id FROM user_groups WHERE group_id = ?`, n.managed)
	mustApply(n.t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.managed, UserIds: append(old, u.Id)}))))
	var dev string
	mustApply(n.t, n.apply(n.enroll("t-"+login, login+"-pc", func(p *raftv1.EnrollDevice) { dev = p.DeviceId })))
	return dev
}

// TestGatekeeperJoinGrace (plan 79 §4.6, question 664): a new device of a required scope with the join grace is free
// until the step after the grace; a restrict of a new device is no new cause (not held, not counted).
func TestGatekeeperJoinGrace(t *testing.T) {
	n := newGkNet(t)
	s := n.settings(n.managed)
	s.Mode, s.JoinGraceMs = "required", 2*3600_000
	gk, key := n.createGatekeeper("wonko", s)
	erin := n.joinScope("erin")
	if n.isRestricted(erin) || count(t, n.db, "gatekeeper_join_grace") != 1 {
		t.Fatalf("a new device in the join grace: %v", n.isRestricted(erin))
	}
	n.step(n.now + 3600_000)
	if n.isRestricted(erin) {
		t.Fatal("the join grace ended early")
	}
	n.step(n.now + 2*3600_000)
	if !n.isRestricted(erin) || count(t, n.db, "gatekeeper_join_grace") != 0 {
		t.Fatal("the step after the join grace")
	}
	// A restrict of the new device is no new cause (it is restricted already): also a braked gatekeeper applies it,
	// and the brake does not count it.
	n.exec(`UPDATE gatekeepers SET braked_ms = 1 WHERE id = ?`, gk)
	mustApply(t, n.verdicts(gk, key, restrictV(erin)))
	var cause string
	_ = n.db.QueryRow(`SELECT cause FROM device_restrictions WHERE device_id = ?`, erin).Scan(&cause)
	if n.result(gk, erin) != machine.VerdictApplied || !n.isRestricted(erin) || cause != causeVerdict ||
		n.restricts(gk) != 0 || len(n.held(gk)) != 0 {
		t.Fatalf("a restrict of a new device: %s, cause %q, count %d", n.result(gk, erin), cause, n.restricts(gk))
	}
	mustApply(t, n.verdicts(gk, key, okV(erin)))
	if n.isRestricted(erin) {
		t.Error("the first ok")
	}
}

// TestGatekeeperPause (plan 79 §4.6, §4.7, question 669): a pause keeps the causes, records a restrict without a cause
// and stops missing; the alert once each day of the pause; the resume applies the recorded restrict through the brake.
func TestGatekeeperPause(t *testing.T) {
	n := newGkNet(t)
	n.webhook()
	fleet := n.fleet(9)
	s := n.settings(n.managed)
	s.Mode, s.FreshMs, s.GraceMs = "required", 3600_000, 86400_000
	gk, key := n.createGatekeeper("wonko", s)
	mustApply(t, n.verdicts(gk, key, restrictV(fleet[0])))
	mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
	paused := n.now
	mustApply(t, n.verdicts(gk, key, restrictV(fleet[1])))
	if n.result(gk, fleet[1]) != machine.VerdictRecorded || n.isRestricted(fleet[1]) || !n.isRestricted(fleet[0]) {
		t.Fatal("the pause")
	}
	for h := int64(1); h <= 50; h++ {
		n.step(paused + h*3600_000)
	}
	if got := n.events(EventGatekeeperPaused); got != 2 {
		t.Errorf("alert.gatekeeper_paused after 50 hours: %d, want 2", got)
	}
	if c := count(t, n.db, "device_restrictions"); c != 1 {
		t.Errorf("a paused gatekeeper wrote missing: %d causes", c)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk}))))
	if n.result(gk, fleet[1]) != machine.VerdictApplied || !n.isRestricted(fleet[1]) || n.restricts(gk) != 2 {
		t.Errorf("the resume: %s, count %d", n.result(gk, fleet[1]), n.restricts(gk))
	}
}

// TestGatekeeperExpiry (plan 79 §4.7, questions 659 and 663): the alerts 30 and 7 days before the expiry, one time
// each; the expiry in the step ends the causes with alert.gatekeeper_ended; a device that left the scope loses its row
// in the step; a step with a false freshness statement is refused (the time of the voters).
func TestGatekeeperExpiry(t *testing.T) {
	n := newGkNet(t)
	n.webhook()
	dave := n.addUserV2("dave")
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dave.device, GroupIds: []string{n.managed}}))))
	s := n.settings(n.managed)
	s.ExpiresMs = n.now + 40*86400_000
	gk, key := n.createGatekeeper("wonko", s)
	exp := s.ExpiresMs
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
	n.exec(`DELETE FROM gatekeeper_restricts`)
	mustApply(t, n.verdicts(gk, key, restrictV(dave.device)))
	// dave leaves the scope: the step deletes its row with gatekeeper.released.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dave.device}))))
	n.step(n.now + 3600_000)
	if n.hasCause(gk, dave.device) || n.events(EventGatekeeperReleased) != 1 || n.events(EventGatekeeperExpiring) != 0 {
		t.Fatalf("the step: dave %v, released %d, expiring %d", n.hasCause(gk, dave.device),
			n.events(EventGatekeeperReleased), n.events(EventGatekeeperExpiring))
	}
	n.step(exp - 30*86400_000 + 3600_000)
	n.step(exp - 30*86400_000 + 2*3600_000)
	if got := n.events(EventGatekeeperExpiring); got != 1 {
		t.Errorf("30 days before the expiry: %d alerts", got)
	}
	n.step(exp - 7*86400_000 + 3600_000)
	n.step(exp - 7*86400_000 + 2*3600_000)
	if got := n.events(EventGatekeeperExpiring); got != 2 {
		t.Errorf("7 days before the expiry: %d alerts", got)
	}
	// A false freshness statement (not of a voter): refused, the gatekeeper stays.
	n.tick(exp + 3600_000)
	var version uint64
	_ = n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version)
	body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(exp+3600_000)))
	stranger, _, _ := sign.GenerateEd25519()
	stmt, _ := sign.Sign(sign.PurposeFreshness, body, stranger)
	wantReject(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONSENT_STEP,
		&raftv1.ConsentStep{Freshness: stmt})), "freshness")
	if !n.isRestricted(n.carol.device) {
		t.Fatal("a false step ended the gatekeeper")
	}
	mustApply(t, n.apply(n.consentStep(exp+3600_000)))
	var revoked bool
	_ = n.db.QueryRow(`SELECT revoked_ms IS NOT NULL FROM gatekeepers WHERE id = ?`, gk).Scan(&revoked)
	if !revoked || n.isRestricted(n.carol.device) || n.events(EventGatekeeperEnded) != 1 {
		t.Fatalf("the expiry: revoked %v, carol restricted %v, ended %d", revoked, n.isRestricted(n.carol.device),
			n.events(EventGatekeeperEnded))
	}
	if lines := n.auditLines(); !slices.Contains(lines, auditGatekeeperExpired+" "+gk+" "+gk) {
		t.Errorf("the audit line of the expiry: %v", lines)
	}
}

// TestGatekeeperExemption (plan 79 §4.7, question 669, G-11): an exemption holds the gatekeeper causes and not the
// consent cause; it ends at the first step after its end, or at once with the end; a second exemption in 30 days is an
// alert; the own device needs a second person; the limits of the operation.
func TestGatekeeperExemption(t *testing.T) {
	n := newGkNet(t)
	n.webhook()
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
	exempt := func(until int64) []*raftv1.Operation {
		return ops(&raftv1.ExemptDevice{DeviceId: n.carol.device, UntilMs: until, Reason: "repair of the agent"})
	}
	for _, c := range []struct {
		o    *raftv1.ExemptDevice
		want string
	}{
		{&raftv1.ExemptDevice{DeviceId: n.carol.device}, "reason"},
		{&raftv1.ExemptDevice{DeviceId: n.carol.device, Reason: "x", UntilMs: n.now + 8*86400_000}, "at most"},
		{&raftv1.ExemptDevice{DeviceId: n.carol.device, Reason: "two\nlines"}, "reason"},
		{&raftv1.ExemptDevice{DeviceId: "dev_x", Reason: "x"}, "no device"},
		{&raftv1.ExemptDevice{DeviceId: n.carol.device, End: true}, "no exemption"},
	} {
		wantReject(t, n.apply(n.csBad(ops(c.o))), c.want)
	}
	if r := n.risk(exempt(0)); r != RiskMedium {
		t.Errorf("the class of an exemption: %v", r)
	}
	mustApply(t, n.apply(n.cs(exempt(n.now+3*3600_000))))
	if n.isRestricted(n.carol.device) {
		t.Fatal("an exemption did not hold the cause")
	}
	// The consent cause stays.
	n.exec(`UPDATE devices SET consent_restricted_ms = 1 WHERE id = ?`, n.carol.device)
	if !n.isRestricted(n.carol.device) {
		t.Error("an exemption held the consent cause")
	}
	n.exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, n.carol.device)
	// The first step after the end: the cause applies again.
	n.step(n.now + 3600_000)
	if n.isRestricted(n.carol.device) {
		t.Fatal("the exemption ended early")
	}
	n.step(n.now + 3*3600_000)
	if !n.isRestricted(n.carol.device) {
		t.Fatal("the exemption did not end with the step after its end")
	}
	if n.events(EventGatekeeperExemptionRepeated) != 0 {
		t.Fatal("an alert of the first exemption")
	}
	// A second exemption in 30 days: the alert; the end is low and at once.
	mustApply(t, n.apply(n.cs(exempt(0))))
	if n.isRestricted(n.carol.device) || n.events(EventGatekeeperExemptionRepeated) != 1 {
		t.Fatalf("the second exemption: restricted %v, alerts %d", n.isRestricted(n.carol.device),
			n.events(EventGatekeeperExemptionRepeated))
	}
	end := ops(&raftv1.ExemptDevice{DeviceId: n.carol.device, End: true})
	if r := n.risk(end); r != RiskLow {
		t.Errorf("the class of the end: %v", r)
	}
	mustApply(t, n.apply(n.cs(end)))
	if !n.isRestricted(n.carol.device) {
		t.Error("the end of the exemption")
	}
	// The own device: the owner alone does not apply it; an admin as a second person does.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{n.managed}},
		&raftv1.SetUserState{UserId: n.bob.user, State: "active"}))))
	own := ops(&raftv1.ExemptDevice{DeviceId: n.owner.device, Reason: "my laptop"})
	rv, err := Preview(ctx, n.db, n.owner.user, own, n.now)
	if err != nil || !slices.Contains(rv.Warnings, exemptOwnWarning) {
		t.Fatalf("the review of the own device: %v %v", rv, err)
	}
	data, id := n.propose(n.owner, own, v2{stepUp: true})
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" {
		t.Fatalf("the owner exempts the own device alone: %s", n.state(id))
	}
	mustApply(t, n.apply(n.decide(n.bob, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("with a second person: %s", n.state(id))
	}
	// The ended rows go 30 days after their end.
	n.step(n.now + exemptionMemoryMs + 8*86400_000)
	if c := count(t, n.db, "device_exemptions"); c != 0 {
		t.Errorf("the ended exemptions after 30 days: %d rows", c)
	}
}

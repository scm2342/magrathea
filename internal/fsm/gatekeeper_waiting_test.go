package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// cause is the cause of the row of the gatekeeper for the device ("": no row).
func (n *gkNet) cause(gk, dev string) string {
	var c string
	_ = n.db.QueryRow(`SELECT cause FROM device_restrictions WHERE gatekeeper_id = ? AND device_id = ?`, gk, dev).Scan(&c)
	return c
}

// notice is the deadline of the notice of the mode required for the device (0: none).
func (n *gkNet) notice(dev string) int64 {
	n.t.Helper()
	m, err := statemodel.Restrictions(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		n.t.Fatal(err)
	}
	for _, r := range m[dev] {
		if r.GetCause() == statemodel.CauseNotice {
			return r.GetDeadlineMs()
		}
	}
	return 0
}

// members changes the groups of a device: in the group of the scope, or not.
func (n *gkNet) members(dev string, in bool) {
	n.t.Helper()
	o := &raftv1.SetDeviceGroups{DeviceId: dev}
	if in {
		o.GroupIds = []string{n.managed}
	}
	mustApply(n.t, n.apply(n.cs(ops(o))))
}

// TestGatekeeperWaitingRestrict (S-668, SR-2027-01-02): a restrict that gave no cause (the device was outside the scope,
// or it left the scope with its cause) gives the cause when the device is in the scope: in the mode verdict in the next
// step, through the brake; in the mode required at once, as a device without a verdict (the brake does not count it).
func TestGatekeeperWaitingRestrict(t *testing.T) {
	t.Run("verdict", func(t *testing.T) {
		n := newGkNet(t)
		n.webhook()
		n.fleet(9)
		gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
		mustApply(t, n.verdicts(gk, key, restrictV(n.bob.device), restrictV(n.carol.device)))
		if n.result(gk, n.bob.device) != machine.VerdictOutsideScope || !n.isRestricted(n.carol.device) {
			t.Fatal("the verdicts")
		}
		n.members(n.carol.device, false)
		n.step(n.now + 3600_000) // the cause of carol goes
		n.members(n.carol.device, true)
		n.members(n.bob.device, true)
		if n.hasCause(gk, n.carol.device) {
			t.Fatal("the step did not delete the cause outside the scope")
		}
		before, events := n.restricts(gk), n.events(EventGatekeeperRestricted)
		n.step(n.now + 3600_000)
		for _, d := range []string{n.carol.device, n.bob.device} {
			if !n.isRestricted(d) || n.cause(gk, d) != causeVerdict || n.result(gk, d) != machine.VerdictApplied {
				t.Errorf("the waiting restrict of %s: restricted %v, %q", d, n.isRestricted(d), n.result(gk, d))
			}
		}
		if n.restricts(gk) != before+2 || n.events(EventGatekeeperRestricted) != events+1 {
			t.Errorf("the brake counts %d (before %d), %d events (before %d)", n.restricts(gk), before,
				n.events(EventGatekeeperRestricted), events)
		}
	})
	t.Run("required", func(t *testing.T) {
		n := newGkNet(t)
		s := n.settings(n.managed)
		s.Mode = "required"
		gk, key := n.createGatekeeper("wonko", s)
		mustApply(t, n.verdicts(gk, key, restrictV(n.bob.device)))
		n.members(n.bob.device, true)
		if !n.isRestricted(n.bob.device) {
			t.Fatal("a device with a restrict that entered a required scope is free")
		}
		n.step(n.now + 3600_000)
		if !n.isRestricted(n.bob.device) || n.cause(gk, n.bob.device) != causeVerdict || n.restricts(gk) != 0 {
			t.Errorf("the step: restricted %v, cause %q, count %d", n.isRestricted(n.bob.device), n.cause(gk, n.bob.device),
				n.restricts(gk))
		}
	})
	// The last device of the owners stays free, also in the mode required.
	t.Run("last owner", func(t *testing.T) {
		n := newGkNet(t)
		n.members(n.owner.device, true)
		s := n.settings(n.managed)
		s.Mode = "required"
		gk, key := n.createGatekeeper("wonko", s)
		mustApply(t, n.verdicts(gk, key, restrictV(n.owner.device)))
		n.step(n.now + 3600_000)
		if n.result(gk, n.owner.device) != machine.VerdictLastOwner || n.isRestricted(n.owner.device) {
			t.Errorf("the last device of the owners: %s, restricted %v", n.result(gk, n.owner.device),
				n.isRestricted(n.owner.device))
		}
	})
	// The switch to the mode required and the resume start the waiting causes through the brake, not all at once.
	for _, resume := range []bool{false, true} {
		name := map[bool]string{false: "switch", true: "resume"}[resume]
		t.Run(name, func(t *testing.T) {
			n := newGkNet(t)
			fleet := n.fleet(20)
			n.exec(`DELETE FROM device_groups WHERE device_id <> ?`, n.carol.device)
			s := n.settings(n.managed)
			if resume {
				s.Mode = "required"
			}
			gk, key := n.createGatekeeper("wonko", s)
			mustApply(t, n.verdicts(gk, key, restrictAll(fleet)...))
			if resume {
				mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
			}
			n.exec(`INSERT OR IGNORE INTO device_groups SELECT id, ? FROM devices WHERE host_number >= 1000`, n.managed)
			op := ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk})
			if !resume {
				s.Mode = "required"
				op = ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: s})
			}
			mustApply(t, n.apply(n.cs(op)))
			free := 0
			for _, d := range fleet {
				if !n.isRestricted(d) {
					free++
				}
			}
			if braked, _ := n.braked(gk); !braked || n.restricts(gk) != 10 || free != 10 || len(n.held(gk)) != 10 {
				t.Errorf("the brake %v, %d causes, %d free, %d held", braked, n.restricts(gk), free, len(n.held(gk)))
			}
		})
	}
}

// TestGatekeeperRequiredEnded (S-668, ADR-0105 item 6): in the mode required, a device whose restrict ended or was
// dropped has no fresh ok: a notice, and the cause missing after the fresh time and the grace period.
func TestGatekeeperRequiredEnded(t *testing.T) {
	n := newGkNet(t)
	fleet := n.fleet(9)
	s := n.settings(n.managed)
	s.Mode, s.FreshMs, s.GraceMs = "required", 3600_000, 86400_000
	s.BrakeCount, s.BrakePercent = 1, 0
	gk, key := n.createGatekeeper("wonko", s)
	all := []*signv1.GatekeeperVerdict{}
	for _, d := range fleet[1:] {
		all = append(all, okV(d))
	}
	v := restrictV(n.carol.device)
	tm := n.nextTime(gk)
	v.EndMs = tm + 2*3600_000
	mustApply(t, n.apply(n.batchCmd(key, n.batch(gk, tm, append(all, v, restrictV(fleet[0]))...))))
	if !n.isRestricted(n.carol.device) || n.result(gk, fleet[0]) != machine.VerdictHeld {
		t.Fatal("the verdicts")
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: gk}))))
	n.step(tm + 3*3600_000)
	if n.result(gk, n.carol.device) != machine.VerdictEnded || n.isRestricted(n.carol.device) {
		t.Fatalf("the end of the verdict: %s", n.result(gk, n.carol.device))
	}
	n.exec(`DELETE FROM gatekeeper_restricts`)
	for h := int64(4); h <= 20; h += 4 { // the others stay fresh
		n.tick(tm + h*3600_000)
		mustApply(t, n.verdicts(gk, key, all...))
		n.step(tm + h*3600_000 + 60_000)
	}
	if n.notice(n.carol.device) == 0 || n.notice(fleet[0]) == 0 || n.isRestricted(n.carol.device) || n.isRestricted(fleet[0]) {
		t.Fatalf("no notice in the grace period: %d %d", n.notice(n.carol.device), n.notice(fleet[0]))
	}
	n.tick(tm + 32*3600_000)
	mustApply(t, n.verdicts(gk, key, all...))
	n.exec(`UPDATE gatekeepers SET brake_count = 10`)
	n.step(tm + 32*3600_000)
	for _, d := range []string{n.carol.device, fleet[0]} {
		if n.cause(gk, d) != causeMissing || !n.isRestricted(d) {
			t.Errorf("no cause missing after the grace period: %q (%s)", n.cause(gk, d), n.result(gk, d))
		}
	}
	mustApply(t, n.verdicts(gk, key, okV(n.carol.device)))
	if n.isRestricted(n.carol.device) {
		t.Error("the ok did not end the cause")
	}
}

// TestGatekeeperResumeLongPause (S-669, SR-2027-01-02, plan 79 §4.6): after a pause that is longer than the fresh time
// and the grace period, the resume starts the deadline of each device again: the next step restricts none, and the
// cause missing comes only after the fresh time and the grace period from the resume. The switch to the mode required
// does the same with the old verdicts ok of the mode verdict.
func TestGatekeeperResumeLongPause(t *testing.T) {
	for _, resume := range []bool{true, false} {
		t.Run(map[bool]string{true: "resume", false: "switch"}[resume], func(t *testing.T) {
			n := newGkNet(t)
			fleet := n.fleet(29)
			s := n.settings(n.managed)
			s.FreshMs, s.GraceMs = 3600_000, 86400_000
			if resume {
				s.Mode = "required"
			}
			gk, key := n.createGatekeeper("wonko", s)
			oks := []*signv1.GatekeeperVerdict{okV(n.carol.device)}
			for _, d := range fleet {
				oks = append(oks, okV(d))
			}
			mustApply(t, n.verdicts(gk, key, oks...))
			if resume {
				mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
			}
			start := n.now
			for h := int64(1); h <= 50; h += 7 {
				n.step(start + h*3600_000)
			}
			op := ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk})
			if !resume {
				s.Mode = "required"
				op = ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: s})
			}
			mustApply(t, n.apply(n.cs(op)))
			at := n.now
			n.step(at + 3600_000)
			if c := count(t, n.db, "device_restrictions"); c != 0 {
				braked, stopped := n.braked(gk)
				t.Fatalf("the first step: %d causes, braked %v, stopped %v", c, braked, stopped)
			}
			n.step(at + 2*3600_000)
			if got, want := n.notice(fleet[0]), at+25*3600_000; got < want-60_000 || got > want+60_000 {
				t.Errorf("the deadline of the notice: %d, want %d", got, want)
			}
			n.step(at + 24*3600_000)
			if c := count(t, n.db, "device_restrictions"); c != 0 {
				t.Errorf("before the deadline: %d causes", c)
			}
			n.step(at + 27*3600_000)
			if c := count(t, n.db, "device_restrictions"); c != 10 || len(n.held(gk)) != 1 {
				t.Errorf("after the deadline: %d causes (the limit of one hour is 10), %d held", c, len(n.held(gk)))
			}
		})
	}
}

// TestGatekeeperLastOwnerDevices (S-674, SR-2027-01-02, ADR-0105 item 2): only a device that can call the API is a way
// out for the owners: an unmanaged device, a Kubernetes Service and a workload of an owner do not count.
func TestGatekeeperLastOwnerDevices(t *testing.T) {
	for _, kind := range []string{"unmanaged", "service", "workload", "laptop"} {
		t.Run(kind, func(t *testing.T) {
			n := newGkNet(t)
			gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
			n.members(n.owner.device, true)
			other := n.fleet(1)[0]
			n.exec(`DELETE FROM device_groups WHERE device_id = ?`, other)
			n.exec(`UPDATE devices SET owner_user_id = ? WHERE id = ?`, n.owner.user, other)
			switch kind {
			case "unmanaged":
				n.exec(`INSERT INTO unmanaged_devices VALUES (?, 86400000, 0, 172800000)`, other)
			case "service":
				n.k8sDevice(other)
			case "workload":
				n.workloadDevice(other)
			}
			mustApply(t, n.verdicts(gk, key, restrictV(n.owner.device)))
			want := machine.VerdictLastOwner
			if kind == "laptop" {
				want = machine.VerdictApplied
			}
			if got := n.result(gk, n.owner.device); got != want {
				t.Errorf("the other device of the owner is a %s: %q, want %q", kind, got, want)
			}
		})
	}
}

// workloadDevice marks the device as an instance of a workload class.
func (n *gkNet) workloadDevice(dev string) {
	n.t.Helper()
	conn, err := n.db.Conn(ctx)
	if err != nil {
		n.t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, `INSERT INTO workload_instances (device_id, class_id, name, keys,
		enrolled_ms) VALUES ('` + dev + `', 'wlc_x', 'i', 'memory', 1)`, `PRAGMA foreign_keys = ON`} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			n.t.Fatal(err)
		}
	}
}

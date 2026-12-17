package fsm

import (
	"context"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestSettings (plans/24): the checks of SetSetting, the risk classes, the undo, and the warnings of the review
// (conflicts, question 107; a DNS server without a policy rule, question 108).
func TestSettings(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	set := func(layer, target, key, value, rule string, prio int32) *raftv1.SetSetting {
		return &raftv1.SetSetting{Layer: layer, TargetId: target, Key: key, Value: value, Rule: rule, Priority: prio}
	}
	n.enableAll()
	a, b := n.group("a"), n.group("b")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(a, b, &raftv1.SetDeviceGroups{DeviceId: n.owner.device,
		GroupIds: []string{a.Id, b.Id}}), nil)))
	for _, c := range []struct {
		s    *raftv1.SetSetting
		want string
	}{
		{set("network", "", "sshd.enabled", `true`, "", 0), "unknown setting"},
		{set("network", "", "tun.mtu", `100`, "", 0), "1280 to 9000"},
		{set("network", "", "exit.mode", "", "simple", 0), "only the admin sets it"},
		{set("network", "", "tun.mtu", "", "maybe", 0), "rule"},
		{set("network", "x", "tun.mtu", "1400", "", 0), "no target"},
		{set("group", "grp_x", "tun.mtu", "1400", "", 0), "no group"},
		{set("device", n.owner.device, "tun.mtu", "1400", "", 3), "a priority only in the layer group"},
		{set("user", "", "tun.mtu", "1400", "", 0), "layer"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.s), nil)), c.want)
	}
	for _, c := range []struct {
		s    *raftv1.SetSetting
		risk Risk
	}{
		{set("network", "", "tun.mtu", "1400", "", 0), RiskMedium},
		{set("network", "", "log.level", "", "locked", 0), RiskHigh},
		{set("network", "", "dns.mode", `"full"`, "", 0), RiskHigh},
		{set("network", "", "dns.servers", `["10.87.0.53"]`, "", 0), RiskHigh},
	} {
		rv, err := Preview(ctx, n.db, n.owner.user, ops(c.s), n.f.now.UnixMilli())
		if err != nil || rv.Risk != c.risk {
			t.Errorf("%v: risk %v %v, want %v", c.s, rv.Risk, err, c.risk)
		}
	}
	// Two groups with the same priority and different values: the review warns.
	rv, err := Preview(ctx, n.db, n.owner.user, ops(set("group", a.Id, "tun.mtu", "1400", "", 0),
		set("group", b.Id, "tun.mtu", "1500", "", 0)), n.f.now.UnixMilli())
	if err != nil || !strings.Contains(strings.Join(rv.Warnings, "\n"), "tun.mtu: group:b and group:a have the same priority 0") {
		t.Errorf("conflict warning: %q %v", rv.Warnings, err)
	}
	// The mode full with a DNS server in the overlay without a policy rule: a warning.
	rv, err = Preview(ctx, n.db, n.owner.user, ops(set("network", "", "dns.mode", `"full"`, "", 0),
		set("network", "", "dns.servers", `["10.87.0.1"]`, "", 0)), n.f.now.UnixMilli())
	if err != nil || !strings.Contains(strings.Join(rv.Warnings, "\n"), "no policy rule lets it reach the DNS server 10.87.0.1") {
		t.Errorf("DNS warning: %q %v", rv.Warnings, err)
	}

	// Set, change (undo: the old entry), clear (undo: the entry).
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("group", a.Id, "dns.servers", `["10.87.0.53"]`, "locked", 5)), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("group", a.Id, "dns.servers", `["10.87.0.54"]`, "", 5)), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetSetting().GetValue() != `["10.87.0.53"]` || u[0].GetSetSetting().GetRule() != "locked" {
		t.Errorf("undo of the change: %v", u)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("group", a.Id, "dns.servers", "", "", 0)), nil)))
	if count(t, n.db, "settings") != 0 {
		t.Error("the entry was not removed")
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetSetting().GetPriority() != 5 {
		t.Errorf("undo of the clear: %v", u)
	}
}

// TestMacOSWarnings (plan 51, question 405): the review names a device of macOS (the platform of its last posture
// report) that gets an exit mode (macOS has no exit node and no kill switch in this release) or the DNS mode full
// (on macOS only the names of the zone go to the overlay DNS).
func TestMacOSWarnings(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	n.enableAll()
	set := func(key, value string) *raftv1.SetSetting {
		return &raftv1.SetSetting{Layer: "network", Key: key, Value: value, Rule: "locked"}
	}
	exitOn := ops(set("exit.mode", `"optional"`))
	dnsFull := ops(set("dns.mode", `"full"`), set("dns.servers", `["9.9.9.9"]`))
	has := func(list []*raftv1.Operation, want string) bool {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, list, n.f.now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(strings.Join(rv.Warnings, "\n"), want)
	}
	if has(exitOn, "macOS") || has(dnsFull, "macOS") {
		t.Fatal("a warning of macOS without a device of macOS")
	}
	mac, _ := proto.Marshal(&apiv1.Posture{Platform: "darwin/arm64"})
	mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 100, Posture: mac})))
	if !has(exitOn, "(macOS): exit.mode optional does not apply") {
		t.Error("no warning for the exit mode of a device of macOS")
	}
	if !has(dnsFull, "(macOS): DNS mode full: only the names of the zone") {
		t.Error("no warning for the DNS mode full of a device of macOS")
	}
}

// TestBSDWarnings (plan 57 step h, plan 52 step h): OpenBSD, FreeBSD and Windows have no exit node and no kill switch
// (as macOS), and the DNS mode full covers only the zone (a forward zone of unbound, an NRPT rule): the review names
// the device and its system.
func TestBSDWarnings(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	n.enableAll()
	set := func(key, value string) *raftv1.SetSetting {
		return &raftv1.SetSetting{Layer: "network", Key: key, Value: value, Rule: "locked"}
	}
	exitOn := ops(set("exit.mode", `"required"`))
	dnsFull := ops(set("dns.mode", `"full"`), set("dns.servers", `["9.9.9.9"]`))
	warnings := func(list []*raftv1.Operation) string {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, list, n.f.now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(rv.Warnings, "\n")
	}
	for i, c := range []struct{ platform, label string }{{"openbsd/amd64", "OpenBSD"}, {"freebsd/arm64", "FreeBSD"},
		{"windows/amd64", "Windows"}} { // plan 52 step h: Windows as the BSDs (question 419)
		b, _ := proto.Marshal(&apiv1.Posture{Platform: c.platform})
		mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device,
			ReportedMs: int64(100 + i), Posture: b})))
		if w := warnings(exitOn); !strings.Contains(w, "("+c.label+"): exit.mode required does not apply: "+c.label+
			" has no exit node") || strings.Contains(w, "macOS") {
			t.Errorf("%s: the exit mode: %s", c.label, w)
		}
		if w := warnings(dnsFull); !strings.Contains(w, "("+c.label+"): DNS mode full: only the names of the zone") ||
			!strings.Contains(w, "the DNS of the host") {
			t.Errorf("%s: the DNS mode full: %s", c.label, w)
		}
	}
	// Another system (Linux): no warning.
	b, _ := proto.Marshal(&apiv1.Posture{Platform: "linux/amd64"})
	mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 200,
		Posture: b})))
	if w := warnings(exitOn); strings.Contains(w, "does not apply") {
		t.Errorf("linux: %s", w)
	}
}

// TestNoExitWarningsOtherOps (S-390): the review also names a device without an exit node when it gets an exit mode
// through a group (or a profile), and a device of macOS or Windows when it becomes an exit node or a subnet gateway
// (they can not be one). A device of OpenBSD can be a gateway: no warning for it.
func TestNoExitWarningsOtherOps(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	n.enableAll()
	g := n.group("remote")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetSetting{Layer: "group", TargetId: g.Id,
		Key: "exit.mode", Value: `"optional"`}), nil)))
	warnings := func(list []*raftv1.Operation) string {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, list, n.f.now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(rv.Warnings, "\n")
	}
	join := ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{g.Id}})
	exit := ops(&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device})
	route := ops(&raftv1.PutRoute{Id: newID(t, ids.Route, n.f.now), Name: "lab", Cidrs: []string{"10.1.0.0/24"},
		Gateways: []*raftv1.RouteGateway{{DeviceId: n.owner.device, Weight: 1}}})
	for i, c := range []struct {
		platform, label string
		serves          bool
	}{{"windows/amd64", "Windows", false}, {"darwin/arm64", "macOS", false}, {"openbsd/amd64", "OpenBSD", true}} {
		b, _ := proto.Marshal(&apiv1.Posture{Platform: c.platform})
		mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device,
			ReportedMs: int64(100 + i), Posture: b})))
		if w := warnings(join); !strings.Contains(w, "("+c.label+"): exit.mode optional does not apply") {
			t.Errorf("%s: the exit mode through a group: %q", c.label, w)
		}
		if w := warnings(exit); strings.Contains(w, "can not be an exit node") == c.serves {
			t.Errorf("%s: the exit node: %q", c.label, w)
		}
		if w := warnings(route); strings.Contains(w, "can not be a subnet gateway") == c.serves {
			t.Errorf("%s: the subnet gateway: %q", c.label, w)
		}
	}
}

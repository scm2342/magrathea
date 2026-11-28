package fsm

import (
	"context"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestSettings (plans/24): the checks of SetSetting, the risk classes, the undo, and the warnings of the review
// (conflicts, question 107; a DNS server without a policy rule, question 108).
func TestSettings(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	set := func(layer, target, key, value, rule string, prio int32) *raftv1.SetSetting {
		return &raftv1.SetSetting{Layer: layer, TargetId: target, Key: key, Value: value, Rule: rule, Priority: prio}
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(set("network", "", "tun.mtu", "1400", "", 0)), nil)), "needs a newer Magrathea")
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

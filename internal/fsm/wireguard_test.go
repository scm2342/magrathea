package fsm

import (
	"context"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestWireGuardRanges (plan 58 §2, ADR-0090): the WireGuard ranges are outside the overlay networks, the routes and
// the public ranges; they have room for the pools (an IPv4 /24 and an IPv6 /64 for each bridge). A route can not
// overlap a range. Both operations are admin operations of the class critical, and the undo restores the old values.
func TestWireGuardRanges(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	set := func(c4, c6 string) *raftv1.SetWireGuardRanges {
		return &raftv1.SetWireGuardRanges{Cidr4: c4, Cidr6: c6}
	}
	for _, c := range []struct {
		op   *raftv1.SetWireGuardRanges
		want string
	}{
		{set("10.99.0.0/16", ""), "both ranges"},
		{set("", "fd99::/48"), "both ranges"},
		{set("10.99.0.1/16", "fd99::/48"), "not a network address"},
		{set("10.99.0.0/25", "fd99::/48"), "IPv4 range"},          // no room for a /24 pool
		{set("10.0.0.0/7", "fd99::/48"), "IPv4 range"},            // too large
		{set("10.99.0.0/16", "fd99::/65"), "IPv6 range"},          // no room for a /64 pool
		{set("fd99::/48", "10.99.0.0/16"), "IPv4 range"},          // the families
		{set("10.87.0.0/16", "fd99::/48"), "the overlay network"}, // the overlay of the fixture
		{set("10.99.0.0/16", "fd12:3456:789a::/48"), "the overlay network"},
		{set("8.8.0.0/16", "fd99::/48"), "public"},
		{set("10.99.0.0/16", "2001:db8::/48"), "public"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	// A route in the way, and a route into a range.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.route("lab", []string{"10.99.5.0/24"}, n.owner.device)), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(set("10.99.0.0/16", "fd99::/48")), nil)), "route lab")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(set("10.98.0.0/16", "fd98::/48")), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical {
		t.Fatalf("ranges: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("10.98.0.0/16", "fd98::/48")), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetWireGuardRanges().GetCidr4() != "" {
		t.Errorf("undo of the first ranges: %v", u)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.route("wg", []string{"10.98.7.0/24"}, n.owner.device)), nil)),
		"WireGuard range")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.route("wg6", []string{"fd98:0:0:1::/64"}, n.owner.device)), nil)),
		"WireGuard range")
	var c4, c6 string
	if err := n.db.QueryRow(`SELECT wireguard_cidr4, wireguard_cidr6 FROM networks`).Scan(&c4, &c6); err != nil ||
		c4 != "10.98.0.0/16" || c6 != "fd98::/48" {
		t.Errorf("stored ranges: %q %q %v", c4, c6, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("100.80.0.0/16", "fd97::/56")), nil))) // CGNAT is not public
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetWireGuardRanges().GetCidr4() != "10.98.0.0/16" {
		t.Errorf("undo: %v", u)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("", "")), nil))) // clear
}

// TestWireGuardGate (plan 58 §6): the gate needs the ranges and the gate of the exit nodes (question 496); it is
// critical to turn it on and low to turn it off.
func TestWireGuardGate(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	gate := func(ms int64, quota int32) *raftv1.SetWireGuardGate {
		return &raftv1.SetWireGuardGate{MaxLifetimeMs: ms, PeersPerUser: quota}
	}
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(gate(30*day, 3)), nil)), "wireguard range")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		nil)))
	for _, c := range []struct {
		op   *raftv1.SetWireGuardGate
		want string
	}{
		{gate(1, 3), "1 to 90 days"},
		{gate(91*day, 3), "1 to 90 days"},
		{gate(30*day, -1), "peers for each user"},
		{gate(30*day, 101), "peers for each user"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(gate(30*day, 3)), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "WireGuard") {
		t.Fatalf("gate on: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(gate(30*day, 5)), nil)))
	var ms, quota int64
	if err := n.db.QueryRow(`SELECT wireguard_max_lifetime_ms, wireguard_peers_per_user FROM networks`).Scan(&ms,
		&quota); err != nil || ms != 30*day || quota != 5 {
		t.Errorf("stored gate: %d %d %v", ms, quota, err)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetWireGuardGate().GetMaxLifetimeMs() != 0 ||
		u[0].GetSetWireGuardGate().GetPeersPerUser() != 3 {
		t.Errorf("undo: %v", u)
	}
	// The ranges do not change while the gate is on.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.98.0.0/16",
		Cidr6: "fd98::/48"}), nil)), "gate")
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(gate(0, 3)), n.f.now.UnixMilli()); err != nil ||
		rv.Risk != RiskLow {
		t.Errorf("gate off: risk %v, %v", rv.Risk, err)
	}

	// Without the gate of the exit nodes (a node of an older release): the WireGuard gate stays off.
	o := newAdminNet(t)
	var old []string
	for _, f := range Features() {
		if f != featureExitPublicRanges {
			old = append(old, f)
		}
	}
	node := o.nodeID()
	mustApply(t, o.apply(o.report(o.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.49.0",
		Features: old})))
	mustApply(t, o.apply(o.changeSet(o.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		nil)))
	wantReject(t, o.apply(o.changeSet(o.owner, ops(gate(30*day, 3)), nil)), featureExitPublicRanges)
}

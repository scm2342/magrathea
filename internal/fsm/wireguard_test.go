package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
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

// TestWireGuardBridges (plan 58 §2, §6, ADR-0090): a bridge has a host (a service device, a device of a user with an
// admin role, or a server node behind the gate of ADR-0038), an endpoint, a pool and its own identity address. A
// deleted bridge keeps its pool and its address until the old certificates and the quarantine of the peers end.
func TestWireGuardBridges(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	bridge := func(name, device, endpoint string) *raftv1.PutWireGuardBridge {
		return &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: name, DeviceId: device,
			Endpoint: endpoint}
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(bridge("home", n.owner.device, "vpn.example.org:51820")), nil)),
		"wireguard range")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/23",
		Cidr6: "fd99::/63"}), nil))) // room for two pools
	member := n.addUser("bob") // a user without a role
	for _, c := range []struct {
		op   *raftv1.PutWireGuardBridge
		want string
	}{
		{&raftv1.PutWireGuardBridge{Id: "wgb_x", Name: "home", DeviceId: n.owner.device, Endpoint: "a.example:1"}, "ID"},
		{bridge("Home Net", n.owner.device, "a.example:1"), "DNS label"},
		{bridge("home", "", "a.example:1"), "exactly one"},
		{&raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home", DeviceId: n.owner.device,
			NodeId: n.nodeID(), Endpoint: "a.example:1"}, "exactly one"},
		{bridge("home", "dev_x", "a.example:1"), "no active device"},
		{bridge("home", member.device, "a.example:1"), "admin role"},
		{bridge("home", n.owner.device, "a.example"), "endpoint"},
		{bridge("home", n.owner.device, "a.example:0"), "endpoint"},
		{bridge("home", n.owner.device, "a.example:70000"), "endpoint"},
		{bridge("home", n.owner.device, "a.example:51820\nPostUp = id"), "endpoint"},
		{bridge("home", n.owner.device, "a_b.example:51820"), "endpoint"},
		{&raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home", NodeId: n.nodeID(),
			Endpoint: "a.example:1"}, "node routing on"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	home := bridge("home", n.owner.device, "vpn.example.org:51820")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(home), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "reads the traffic") {
		t.Fatalf("bridge: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(home), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetDeleteWireGuardBridge().GetId() != home.Id {
		t.Errorf("undo of a new bridge: %v", u)
	}
	var pool, host int64
	if err := n.db.QueryRow(`SELECT pool, host_number FROM wireguard_bridges WHERE id = ?`, home.Id).Scan(&pool,
		&host); err != nil || pool != 0 || host < FirstDeviceHost {
		t.Fatalf("pool %d, host %d, %v", pool, host, err)
	}
	if free, err := findFreeHosts(ctx, n.db, n.netID(), n.f.now.UnixMilli(), 1000, "", false); err != nil ||
		slices.Contains(free, uint32(host)) {
		t.Errorf("the address of the bridge identity is free: %v", err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(bridge("home", n.owner.device, "b.example:1")), nil)), "exists")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(bridge("office", n.owner.device, "b.example:1")), nil)),
		"already a bridge")
	// A change of the endpoint keeps the pool and the address; the host does not change.
	moved := proto.Clone(home).(*raftv1.PutWireGuardBridge)
	moved.Endpoint, moved.DnsForward = "[2001:db8::1]:51820", true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(moved), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutWireGuardBridge().GetEndpoint() != "vpn.example.org:51820" {
		t.Errorf("undo of a change: %v", u)
	}
	moved.DeviceId = member.device
	wantReject(t, n.apply(n.changeSet(n.owner, ops(moved), nil)), "host of a bridge does not change")

	// A service device (a device of a profile) can be a bridge host.
	prf := n.profile("bridges")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("t-svc", "profile", prf.Id, "auto", 1)), nil)))
	var svc string
	mustApply(t, n.apply(n.enroll("t-svc", "svc-1", func(p *raftv1.EnrollDevice) { svc = p.DeviceId })))
	office := bridge("office", svc, "office.example:51820")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(office), nil)))
	// The ranges have room for two pools.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteWireGuardBridge{Id: office.Id}), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutWireGuardBridge().GetName() != "office" {
		t.Errorf("undo of a delete: %v", u)
	}
	// The pool and the address of the deleted bridge stay blocked.
	var deleted sql.NullInt64
	if err := n.db.QueryRow(`SELECT deleted_ms FROM wireguard_bridges WHERE id = ?`, office.Id).Scan(&deleted); err != nil ||
		!deleted.Valid {
		t.Errorf("deleted bridge: %v %v", deleted, err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(bridge("third", svc, "c.example:1")), nil)), "no free pool")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.98.0.0/16",
		Cidr6: "fd98::/48"}), nil)), "bridge")
}

// TestWireGuardOffers (plan 58 §2, §6, questions 494 and 498): an offer gives a group or a profile the right to add
// peers on some bridges, with the groups of the peers (none or inherit) and the approval (admin or none). An offer is
// high; with inherit or without an approval it is critical and the review warns. A deleted bridge or group leaves the
// offers.
func TestWireGuardOffers(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16",
		Cidr6: "fd99::/48"}), nil)))
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	g := n.group("family")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(home, g), nil)))
	offer := func(groups, approval string, bridges ...string) *raftv1.SetWireGuardOffer {
		return &raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: bridges, Groups: groups,
			Approval: approval}
	}
	for _, c := range []struct {
		op   *raftv1.SetWireGuardOffer
		want string
	}{
		{&raftv1.SetWireGuardOffer{TargetKind: "user", TargetId: n.owner.user, BridgeIds: []string{home.Id},
			Groups: "none", Approval: "admin"}, "profile or group"},
		{&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: "grp_x", BridgeIds: []string{home.Id},
			Groups: "none", Approval: "admin"}, "no group"},
		{offer("all", "admin", home.Id), "none or inherit"},
		{offer("none", "maybe", home.Id), "admin or none"},
		{offer("none", "admin"), "without a bridge"},
		{offer("none", "admin", home.Id, home.Id), "twice"},
		{offer("none", "admin", "wgb_x"), "no bridge"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	for _, c := range []struct {
		op   *raftv1.SetWireGuardOffer
		risk Risk
		warn string
	}{
		{offer("none", "admin", home.Id), RiskHigh, ""},
		{offer("inherit", "admin", home.Id), RiskCritical, "groups of their owners"},
		{offer("none", "none", home.Id), RiskCritical, "without an approval"},
	} {
		rv, err := Preview(ctx, n.db, n.owner.user, ops(c.op), n.f.now.UnixMilli())
		if err != nil || rv.Risk != c.risk || !strings.Contains(strings.Join(rv.Warnings, "\n"), c.warn) {
			t.Errorf("offer %s/%s: risk %v, warnings %q, %v", c.op.GetGroups(), c.op.GetApproval(), rv.Risk,
				rv.Warnings, err)
		}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("none", "admin", home.Id)), nil)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetSetWireGuardOffer().GetClear() {
		t.Errorf("undo of a new offer: %v", u)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("inherit", "none", home.Id)), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetWireGuardOffer().GetGroups() != "none" {
		t.Errorf("undo of a change: %v", u)
	}
	var groups, approval string
	if err := n.db.QueryRow(`SELECT groups, approval FROM wireguard_offers WHERE target_id = ?`, g.Id).Scan(&groups,
		&approval); err != nil || groups != "inherit" || approval != "none" {
		t.Errorf("stored offer: %s %s %v", groups, approval, err)
	}
	// A deleted bridge leaves the offer; an offer without a bridge goes.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteWireGuardBridge{Id: home.Id}), nil)))
	var count int
	if err := n.db.QueryRow(`SELECT count(*) FROM wireguard_offers`).Scan(&count); err != nil || count != 0 {
		t.Errorf("offers after the deletion of the bridge: %d %v", count, err)
	}
	// A deleted group leaves no offer.
	home2 := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home2",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(home2, offer("none", "admin", home2.Id)), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.Id}), nil)))
	if err := n.db.QueryRow(`SELECT count(*) FROM wireguard_offers`).Scan(&count); err != nil || count != 0 {
		t.Errorf("offers after the deletion of the group: %d %v", count, err)
	}
}

// wgKey is a WireGuard public key for the tests: 32 bytes of b in base64.
func wgKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// TestWireGuardPeers (plan 58 §2, §6, questions 489 and 498): a user adds peers for themselves on a bridge of an offer
// up to the quota; with the approval admin a peer waits for an approver. The keys are checked and never used twice;
// a name of a peer is a device name; the addresses of an ended peer stay in quarantine. The owner renews, rekeys and
// revokes the own peers; an admin also for others.
func TestWireGuardPeers(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	bob, carol := n.addUser("bob"), n.addUser("carol")
	approver := n.addUser("ann", "approver")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	g := n.group("family")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 2},
		home, g, &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bob.user}},
		&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: []string{home.Id}, Groups: "none",
			Approval: "admin"}), nil)))
	add := func(name, owner, key string) *raftv1.AddWireGuardPeer {
		return &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: name,
			OwnerUserId: owner, PublicKey: key}
	}
	peer := func(id string) (state string, host, end int64) {
		t.Helper()
		if err := n.db.QueryRow(`SELECT state, host, end_ms FROM wireguard_peers WHERE id = ?`, id).Scan(&state, &host,
			&end); err != nil {
			t.Fatal(err)
		}
		return
	}
	iphone := add("iphone", bob.user, wgKey(1))
	rv, err := Preview(ctx, n.db, bob.user, ops(iphone), n.f.now.UnixMilli())
	if err != nil || rv == nil || rv.Risk != RiskHigh {
		t.Fatalf("peer: review %v, %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSet(bob, ops(iphone), nil)))
	if s, h, _ := peer(iphone.Id); s != "pending" || h != 2 {
		t.Errorf("a new peer with the approval admin: %s, host %d", s, h)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetRevokeWireGuardPeer().GetId() != iphone.Id {
		t.Errorf("undo of a new peer: %v", u)
	}
	for _, c := range []struct {
		by   party
		op   *raftv1.AddWireGuardPeer
		want string
	}{
		{bob, add("x1", carol.user, wgKey(9)), "only for themselves"},
		{carol, add("x2", carol.user, wgKey(9)), "no WireGuard offer"},
		{bob, add("x3", bob.user, "AAAA"), "public key"},
		{bob, add("x4", bob.user, wgKey(0)), "public key"},
		{bob, add("x5", bob.user, wgKey(1)), "key is in use"},
		{bob, add("bob-pc", bob.user, wgKey(9)), "in use"},
		{bob, add("iphone", bob.user, wgKey(9)), "in use"},
		{bob, add("Bad Name", bob.user, wgKey(9)), "DNS label"},
	} {
		wantReject(t, n.apply(n.changeSet(c.by, ops(c.op), nil)), c.want)
	}
	wantReject(t, n.apply(n.changeSet(bob, ops(&raftv1.RenameDevice{DeviceId: bob.device, Name: "iphone"}), nil)),
		"in use")
	tablet := add("tablet", bob.user, wgKey(2))
	mustApply(t, n.apply(n.changeSet(bob, ops(tablet), nil)))
	wantReject(t, n.apply(n.changeSet(bob, ops(add("laptop", bob.user, wgKey(3))), nil)), "quota")
	// The approval: an approver, not the owner.
	wantReject(t, n.apply(n.changeSet(bob, ops(&raftv1.ApproveWireGuardPeer{Id: iphone.Id}), nil)), "approver")
	mustApply(t, n.apply(n.changeSet(approver, ops(&raftv1.ApproveWireGuardPeer{Id: iphone.Id}), nil)))
	if s, _, end := peer(iphone.Id); s != "active" || end != n.f.now.UnixMilli()+30*day {
		t.Errorf("approved: %s, end %d", s, end)
	}
	wantReject(t, n.apply(n.changeSet(approver, ops(&raftv1.ApproveWireGuardPeer{Id: iphone.Id}), nil)), "not pending")
	// A revocation by the owner frees the quota; the address stays in quarantine and the key is never used again.
	mustApply(t, n.apply(n.changeSet(bob, ops(&raftv1.RevokeWireGuardPeer{Id: tablet.Id}), nil)))
	if s, _, _ := peer(tablet.Id); s != "ended" {
		t.Errorf("revoked: %s", s)
	}
	wantReject(t, n.apply(n.changeSet(bob, ops(add("laptop", bob.user, wgKey(2))), nil)), "key is in use")
	laptop := add("laptop", bob.user, wgKey(3))
	mustApply(t, n.apply(n.changeSet(bob, ops(laptop), nil)))
	if _, h, _ := peer(laptop.Id); h != 4 {
		t.Errorf("the address of the revoked peer (3) is in quarantine: got host %d, want 4", h)
	}
	// Rekey and renew by the owner; carol can not.
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.RekeyWireGuardPeer{Id: iphone.Id, PublicKey: wgKey(4)}), nil)),
		"owner")
	wantReject(t, n.apply(n.changeSet(bob, ops(&raftv1.RekeyWireGuardPeer{Id: iphone.Id, PublicKey: wgKey(3)}), nil)),
		"key is in use")
	mustApply(t, n.apply(n.changeSet(bob, ops(&raftv1.RekeyWireGuardPeer{Id: iphone.Id, PublicKey: wgKey(4)}), nil)))
	mustApply(t, n.apply(n.changeSet(bob, ops(&raftv1.RenewWireGuardPeer{Id: iphone.Id}), nil)))
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.RevokeWireGuardPeer{Id: iphone.Id}), nil)), "owner")
	// An admin adds a peer for another user on a bridge without an offer: active at once.
	other := add("guest", carol.user, wgKey(5))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(other), nil)))
	if s, _, _ := peer(other.Id); s != "active" {
		t.Errorf("a peer of an admin: %s", s)
	}
	// Without an approval in the offer, the peer of a user is active at once.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id,
		BridgeIds: []string{home.Id}, Groups: "inherit", Approval: "none"},
		&raftv1.RevokeWireGuardPeer{Id: laptop.Id}), nil)))
	watch := add("watch", bob.user, wgKey(6))
	mustApply(t, n.apply(n.changeSet(bob, ops(watch), nil)))
	var groups string
	var count int
	if err := n.db.QueryRow(`SELECT state || ' ' || groups FROM wireguard_peers WHERE id = ?`, watch.Id).Scan(
		&groups); err != nil || groups != "active inherit" {
		t.Errorf("a peer without an approval: %q %v", groups, err)
	}
	if err := n.db.QueryRow(`SELECT by_offer FROM wireguard_peers WHERE id = ?`, other.Id).Scan(&count); err != nil ||
		count != 0 {
		t.Errorf("a peer of an admin needs no offer: %d %v", count, err)
	}
	// The removal of the owner ends the peers.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveUser{UserId: carol.user}), nil)))
	if s, _, _ := peer(other.Id); s != "ended" {
		t.Errorf("a peer of a removed user: %s", s)
	}
	// The gate off: no new peer.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardGate{MaxLifetimeMs: 0, PeersPerUser: 2}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add("late", bob.user, wgKey(7))), nil)), "off")
	// The deletion of the bridge ends its peers.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteWireGuardBridge{Id: home.Id}), nil)))
	if err := n.db.QueryRow(`SELECT count(*) FROM wireguard_peers WHERE state <> 'ended'`).Scan(&count); err != nil ||
		count != 0 {
		t.Errorf("peers of a deleted bridge: %d %v", count, err)
	}
}

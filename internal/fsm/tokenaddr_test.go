package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestTokenAddress (plan 31, question 168 b): a single-use token with a fixed address: the gate, the checks of the
// address (the pool, the nodes, in use, the reservation of another token), the normal allocation does not take it,
// and the enrollment with the token gets only this address.
func TestTokenAddress(t *testing.T) {
	n := newAdminNet(t)
	prf := n.profile("servers")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	withAddr := func(value, ip4 string, maxUses uint32) *raftv1.CreateToken {
		tok := n.token(value, "profile", prf.GetId(), "auto", maxUses)
		tok.Ip4 = ip4
		return tok
	}
	n.enableAll()
	for _, c := range []struct {
		ip4  string
		uses uint32
		want string
	}{
		{"10.87.0.200", 2, "single-use"},
		{"10.88.0.200", 1, "outside the network"},
		{"10.87.0.1", 1, "for nodes"},
		{"10.87.0.16", 1, "in use"}, // the owner device
		{"fd00::1", 1, "not an IPv4 address"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(withAddr("bad", c.ip4, c.uses)), nil)), c.want)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(withAddr("fixed", "10.87.0.200", 1)), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(withAddr("twice", "10.87.0.200", 1)), nil)), "reserved by token")

	// The normal allocation does not take a reserved address.
	free, err := findFreeHosts(ctx, n.db, n.f.payload.GetNetworkId(), n.now, 1000, "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range free {
		if h == 200 {
			t.Fatal("the reserved address is free for the allocation")
		}
	}
	// The enrollment with the token: another address is refused; the address of the token is taken.
	wantReject(t, n.apply(n.enroll("fixed", "db", nil)), "the address of the token")
	mustApply(t, n.apply(n.enroll("fixed", "db", func(p *raftv1.EnrollDevice) {
		p.Ip4, p.Ip6 = "10.87.0.200", hostIP6(t, n, 200)
	})))
	if _, ip4, _, _ := n.device("db"); ip4 != "10.87.0.200" {
		t.Errorf("db has %s", ip4)
	}
	// TokenAddress gives the leader the address of a token (the enrollment of the node uses it).
	h, ok, err := TokenAddress(ctx, n.db, tokenHash("fixed"))
	if err != nil || !ok || h != 200 {
		t.Errorf("TokenAddress: %d %v %v", h, ok, err)
	}
}

// hostIP6 returns the IPv6 address of host number h in the network of n.
func hostIP6(t *testing.T, n *adminNet, h uint32) string {
	t.Helper()
	var c4, c6 string
	if err := n.db.QueryRow(`SELECT cidr4, cidr6 FROM networks`).Scan(&c4, &c6); err != nil {
		t.Fatal(err)
	}
	p4, _ := parseCIDR4(c4)
	p6, _ := parseCIDR6(c6)
	_, a6, err := hostAddrs(p4, p6, h)
	if err != nil {
		t.Fatal(err)
	}
	return a6.String()
}

// TestTokenReplace (plan 31, question 168 a): a token that replaces a revoked device: the device must be revoked
// (here in the same change set), the token is single-use and high; the new device gets the name, the profile, the
// groups and the address of the old one, also in the reuse time of the address.
func TestTokenReplace(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	prf := n.profile("servers")
	grp := &raftv1.CreateGroup{Id: newID(t, ids.Group, n.f.now), Name: "db"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, grp,
		n.token("first", "profile", prf.GetId(), "auto", 1)), nil)))
	mustApply(t, n.apply(n.enroll("first", "db1", nil)))
	var old string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db1'`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceGroups{DeviceId: old, GroupIds: []string{grp.GetId()}}), nil)))
	_, oldIP, _, _ := n.device("db1")

	replace := func(value string, uses uint32) *raftv1.CreateToken {
		tok := n.token(value, "profile", prf.GetId(), "auto", uses)
		tok.Kind, tok.ProfileId, tok.ReplacesDeviceId = "", "", old
		return tok
	}
	revoke := &raftv1.SetDeviceState{DeviceId: old, State: "revoked"}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(replace("r0", 1)), nil)), "not revoked")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(revoke, replace("r0", 2)), nil)), "single-use")
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_CreateToken{
		CreateToken: replace("r1", 1)}}}); r < RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(revoke, replace("new", 1)), nil)))

	// The device of the token: another name in the request, but the old name, groups and address.
	mustApply(t, n.apply(n.enroll("new", "something", func(p *raftv1.EnrollDevice) {
		p.Ip4, p.Ip6 = oldIP, hostIP6(t, n, uint32(hostOf(t, n, oldIP)))
	})))
	var id string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db1' AND state <> 'revoked'`).Scan(&id); err != nil {
		t.Fatalf("no new db1: %v", err)
	}
	if _, ip4, _, _ := n.device("db1"); ip4 != oldIP {
		t.Errorf("address %s, want %s", ip4, oldIP)
	}
	var groups int
	_ = n.db.QueryRow(`SELECT count(*) FROM device_groups WHERE device_id = ? AND group_id = ?`, id, grp.GetId()).Scan(&groups)
	if groups != 1 {
		t.Error("the groups of the old device are missing")
	}
}

// hostOf returns the host number of the device address ip4.
func hostOf(t *testing.T, n *adminNet, ip4 string) int {
	t.Helper()
	var h int
	if err := n.db.QueryRow(`SELECT host_number FROM devices WHERE ip4 = ?`, ip4).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

// leaseOf is a LeaseIPPool of the node of the network for count addresses.
func (n *adminNet) leaseOf(count uint32) []byte {
	n.t.Helper()
	return n.nodeCommand(n.f.node, n.f.manifest.GetNodes()[0].GetId(), raftv1.CommandType_COMMAND_TYPE_LEASE_IP_POOL,
		&raftv1.LeaseIPPool{Count: count, TimeMs: n.now})
}

// TestTokenAddressInLease (question 175, a bug of release 0.15): in a /24, the lease of the node has the highest
// addresses, and `token create -ip4 .254` was refused. Now the token reserves the address; the join waits until
// the node gives the address back (ReleaseLeaseHost); a node that used the address offline refuses, and the token
// is revoked. The lease of a node is at most 1/8 of the free device addresses.
func TestTokenAddressInLease(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.payload.Cidr4 = "10.23.42.0/24" })
	node := n.f.manifest.GetNodes()[0].GetId()
	prf := n.profile("servers")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	n.enableAll()
	mustApply(t, n.apply(n.leaseOf(64)))
	var leased int
	if err := n.db.QueryRow(`SELECT count(*) FROM ip_leases`).Scan(&leased); err != nil {
		t.Fatal(err)
	}
	// 238 free device addresses (16 to 254, without the owner device): at most 238/8 = 29.
	if leased != 29 {
		t.Errorf("a lease of %d addresses in a /24, want 29 (1/8 of the free addresses)", leased)
	}
	withAddr := func(value, ip4 string) *raftv1.CreateToken {
		tok := n.token(value, "profile", prf.GetId(), "auto", 1)
		tok.Ip4 = ip4
		return tok
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(withAddr("gw", "10.23.42.254")), nil)))
	if w, err := LeaseHolder(ctx, n.db, tokenHash("gw")); err != nil || w != node {
		t.Fatalf("the address waits for %q (%v), want %s", w, err, node)
	}
	ip6 := hostIP6(t, n, 254)
	// Also the node of the lease does not join a device with the token before its lease loop released the address.
	wantReject(t, n.apply(n.enroll("gw", "gw", func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = "10.23.42.254", ip6 })),
		"waits for the release")
	// Only the node of the lease gives the address back.
	release := func(by string, released, refused []uint32) []byte {
		return n.nodeCommand(n.f.node, by, raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST,
			&raftv1.ReleaseLeaseHost{Released: released, Refused: refused})
	}
	wantReject(t, n.apply(release(node, []uint32{20}, nil)), "not in the lease")
	mustApply(t, n.apply(release(node, []uint32{254}, nil)))
	if w, err := LeaseHolder(ctx, n.db, tokenHash("gw")); err != nil || w != "" {
		t.Fatalf("after the release: waits for %q (%v)", w, err)
	}
	mustApply(t, n.apply(n.enroll("gw", "gw", func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = "10.23.42.254", ip6 })))

	// The node used the address offline: it refuses, the token is revoked, the lease stays for the queued join.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(withAddr("late", "10.23.42.253")), nil)))
	mustApply(t, n.apply(release(node, nil, []uint32{253})))
	var revoked bool
	if err := n.db.QueryRow(`SELECT revoked_ms IS NOT NULL FROM tokens WHERE hash = ?`, tokenHash("late")).Scan(&revoked); err != nil || !revoked {
		t.Errorf("the token after a refusal: revoked %v, %v", revoked, err)
	}
	var stays int
	if err := n.db.QueryRow(`SELECT count(*) FROM ip_leases WHERE host_number = 253`).Scan(&stays); err != nil || stays != 1 {
		t.Errorf("the lease of the refused address: %d, %v", stays, err)
	}
	// The queued offline join of the node from its lease wins over a token that reserved the address later: the
	// token is revoked.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(withAddr("lost", "10.23.42.252")), nil)))
	n.addProfileToken("fleet", "auto", 0)
	mustApply(t, n.apply(n.enroll("fleet", "offline", func(p *raftv1.EnrollDevice) {
		p.Ip4, p.Ip6 = "10.23.42.252", hostIP6(t, n, 252)
	})))
	if err := n.db.QueryRow(`SELECT revoked_ms IS NOT NULL FROM tokens WHERE hash = ?`, tokenHash("lost")).Scan(&revoked); err != nil || !revoked {
		t.Errorf("the token after the queued join: revoked %v, %v", revoked, err)
	}
}

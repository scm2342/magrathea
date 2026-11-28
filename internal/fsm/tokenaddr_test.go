package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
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
	wantReject(t, n.apply(n.changeSet(n.owner, ops(withAddr("t0", "10.87.0.200", 1)), nil)), "needs a newer Magrathea")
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

package fsm

import (
	"context"
	"slices"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestWireGuardModel (plan 58 §2, §6, ADR-0090): the model has the bridge identity (only mg:wireguard-bridge, the pools
// as its unsafe networks) and the active peers: not a pending peer, not a peer of a disabled owner, not the peer of a
// user without an offer for the bridge any more, and no peer when the gate is off. The groups of a peer follow the
// offer. A host has FirewallCIDR when its agent reports the device feature.
func TestWireGuardModel(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	bob := n.addUser("bob")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	g := n.group("family")
	offer := func(groups string) *raftv1.SetWireGuardOffer {
		return &raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: []string{home.Id},
			Groups: groups, Approval: "none"}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3},
		home, g, &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bob.user}}, offer("none")), nil)))
	phone := &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: "phone",
		OwnerUserId: bob.user, PublicKey: wgKey(1)}
	mustApply(t, n.apply(n.changeSet(bob, ops(phone), nil)))
	n.reportFeatures(n.owner.device, n.f.now.UnixMilli(), statemodel.FeatureFirewallCIDR)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from wireguard:home to any tcp/22\n"}),
		nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from wireguard:x to any tcp/22\n"}),
		nil)), "wireguard:x does not exist")
	model := func() *policy.Model {
		t.Helper()
		m, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "home.internal", statemodel.CanonicalAPIPort)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := model()
	if len(m.Bridges) != 1 || m.Bridges[0].Pool4.String() != "10.99.0.0/24" || m.Bridges[0].Pool6.String() != "fd99::/64" {
		t.Fatalf("bridges: %+v", m.Bridges)
	}
	var identity *policy.Host
	for i := range m.Hosts {
		switch h := &m.Hosts[i]; {
		case h.ID == home.Id:
			identity = h
		case h.ID == n.owner.device && !h.FirewallCIDR:
			t.Errorf("the device that reports firewall-cidr: %+v", h)
		case h.ID == bob.device && h.FirewallCIDR:
			t.Errorf("a device without the report: %+v", h)
		}
	}
	if identity == nil || !slices.Equal(identity.Groups, []string{policy.GroupWireGuardBridge}) ||
		fmtPrefixes(identity.UnsafeNetworks) != "10.99.0.0/24 fd99::/64" || identity.Bridge != "home" {
		t.Fatalf("bridge identity: %+v", identity)
	}
	if len(m.Peers) != 1 || m.Peers[0].IP4.String() != "10.99.0.2" || m.Peers[0].IP6.String() != "fd99::2" ||
		len(m.Peers[0].Groups) != 0 {
		t.Fatalf("peers: %+v", m.Peers)
	}
	if _, err := policy.Compile(&policy.Policy{}, m); err != nil {
		t.Fatalf("compile: %v", err)
	}
	// The groups follow the offer.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("inherit")), nil)))
	if m := model(); len(m.Peers) != 1 || !slices.Equal(m.Peers[0].Groups, []string{"family", "u:bob"}) {
		t.Errorf("peer with inherit: %+v", m.Peers)
	}
	// Without the offer the peer of a user stops; a peer of an admin does not need it.
	guest := &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: "guest",
		OwnerUserId: bob.user, PublicKey: wgKey(2)}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(guest,
		&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, Clear: true}), nil)))
	if m := model(); len(m.Peers) != 1 || m.Peers[0].ID != guest.Id {
		t.Errorf("peers without the offer: %+v", m.Peers)
	}
	// A disabled owner stops the peers.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: bob.user, State: "disabled"}), nil)))
	if m := model(); len(m.Peers) != 0 {
		t.Errorf("peers of a disabled user: %+v", m.Peers)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	// The gate off: no peer, the bridge stays.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardGate{MaxLifetimeMs: 0, PeersPerUser: 3}), nil)))
	if m := model(); len(m.Peers) != 0 || len(m.Bridges) != 1 {
		t.Errorf("gate off: peers %+v, bridges %+v", m.Peers, m.Bridges)
	}
}

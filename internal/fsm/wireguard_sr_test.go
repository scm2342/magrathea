package fsm

// The findings of SR-2026-12-18 in the WireGuard peers (plan 30).

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

func srKey(i int) string {
	b := make([]byte, 32)
	b[0], b[1], b[2] = byte(i), byte(i>>8), 0x77
	return base64.StdEncoding.EncodeToString(b)
}

// wgNet is a network with the ranges, the gate (a lifetime of one day), the bridge home on the device of the owner,
// and an offer of the group family (bob and eve) for home.
type wgNet struct {
	*adminNet
	home     *raftv1.PutWireGuardBridge
	group    string
	bob, eve party
	day      int64
	k        int
}

func newWGNet(t *testing.T, approval string) *wgNet {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(24 * time.Hour / time.Millisecond)
	s := &wgNet{adminNet: n, day: day}
	s.bob, s.eve = n.addUser("bob"), n.addUser("eve")
	s.home = &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	g := n.group("family")
	s.group = g.Id
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 1 * day, PeersPerUser: 3},
		s.home, g, &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{s.bob.user, s.eve.user}},
		&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: []string{s.home.Id}, Groups: "none",
			Approval: approval}), nil)))
	return s
}

func (s *wgNet) add(owner party, name string) *raftv1.AddWireGuardPeer {
	s.k++
	return &raftv1.AddWireGuardPeer{Id: newID(s.t, ids.WireGuardPeer, s.f.now), BridgeId: s.home.Id, Name: name,
		OwnerUserId: owner.user, PublicKey: srKey(s.k)}
}

// TestPeerEnds (S-406): a change set after the end of a peer ends it: its name is free, and its address goes to no
// other peer while it is in the model.
func TestPeerEnds(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	old := s.add(s.bob, "bobphone")
	mustApply(t, n.apply(n.changeSet(s.bob, ops(old), nil)))
	var end int64
	if err := n.db.QueryRow(`SELECT end_ms FROM wireguard_peers WHERE id = ?`, old.Id).Scan(&end); err != nil {
		t.Fatal(err)
	}
	n.now += 2 * s.day
	again := s.add(s.bob, "bobphone")
	mustApply(t, n.apply(n.changeSet(s.bob, ops(again), nil)))
	var state string
	var ended int64
	if err := n.db.QueryRow(`SELECT state, coalesce(ended_ms, 0) FROM wireguard_peers WHERE id = ?`, old.Id).Scan(
		&state, &ended); err != nil || state != "ended" || ended != end {
		t.Errorf("the peer after its end: %s, ended %d (end %d) %v", state, ended, end, err)
	}
	// Eve uses the other host numbers; after the quarantine no peer gets the address of a peer in the model.
	for i := 0; i < 251; i++ {
		p := s.add(s.eve, fmt.Sprintf("p%d", i))
		mustApply(t, n.apply(n.changeSet(n.owner, ops(p, &raftv1.RevokeWireGuardPeer{Id: p.Id}), nil)))
	}
	n.now += 31 * s.day
	mine := s.add(s.eve, "evephone")
	mustApply(t, n.apply(n.changeSet(s.eve, ops(mine), nil)))
	m, err := statemodel.Model(context.Background(), n.db, n.f.payload.GetNetworkId(), "home.internal",
		statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, p := range m.Peers {
		if other, ok := seen[p.IP4.String()]; ok {
			t.Errorf("the peers %s and %s have the address %s", other, p.Name, p.IP4)
		}
		seen[p.IP4.String()] = p.Name
	}
}

// TestPeerQuarantineLimit (S-407): a user without a role can not fill the pool of a bridge with add and revoke; an
// admin still adds a peer.
func TestPeerQuarantineLimit(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	var o []any
	for i := 0; i < 20; i++ {
		p := s.add(s.eve, fmt.Sprintf("p%d", i))
		o = append(o, p, &raftv1.RevokeWireGuardPeer{Id: p.Id})
	}
	if res := n.apply(n.changeSet(s.eve, ops(o...), nil)); !res.Rejected() {
		t.Error("one change set with 20 pairs of add and revoke applied")
	}
	for i := 0; i < 6; i++ { // the quota 3 plus 3 in the quarantine
		p := s.add(s.eve, fmt.Sprintf("q%d", i))
		mustApply(t, n.apply(n.changeSet(s.eve, ops(p, &raftv1.RevokeWireGuardPeer{Id: p.Id}), nil)))
	}
	wantReject(t, n.apply(n.changeSet(s.eve, ops(s.add(s.eve, "q6")), nil)), "quarantine")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(s.add(s.bob, "bobphone")), nil)))
	n.now += 31 * s.day
	mustApply(t, n.apply(n.changeSet(s.eve, ops(s.add(s.eve, "q7")), nil)))
}

// TestPeerDocuments (S-411): a required document past its deadline stops the peers of the user as it restricts the
// devices of the user; the acceptance starts them again.
func TestPeerDocuments(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	p := s.add(s.bob, "bobphone")
	mustApply(t, n.apply(n.changeSet(s.bob, ops(p), nil)))
	peers := func() int {
		m, err := statemodel.Model(context.Background(), n.db, n.f.payload.GetNetworkId(), "home.internal",
			statemodel.CanonicalAPIPort)
		if err != nil {
			t.Fatal(err)
		}
		return len(m.Peers)
	}
	if peers() != 1 {
		t.Fatal("no peer in the model")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms,
		Title: "T", Text: "R", Target: "network", Required: true}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnforceDocument{DocumentId: id}), nil)))
	if got := peers(); got != 0 {
		t.Errorf("%d peers of a user with an overdue document in the model", got)
	}
}

// TestPeerGroupsFollowOffers (S-417): the groups setting of a peer that an admin added follows the present offers.
func TestPeerGroupsFollowOffers(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	offer := func(groups string) *raftv1.SetWireGuardOffer {
		return &raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: s.group, BridgeIds: []string{s.home.Id},
			Groups: groups, Approval: "none"}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("inherit")), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(s.add(s.bob, "ipad")), nil))) // an admin adds it for bob
	groups := func() []string {
		m, err := statemodel.Model(context.Background(), n.db, n.f.payload.GetNetworkId(), "home.internal",
			statemodel.CanonicalAPIPort)
		if err != nil || len(m.Peers) != 1 {
			t.Fatalf("the model: %d peers %v", len(m.Peers), err)
		}
		return m.Peers[0].Groups
	}
	if len(groups()) == 0 {
		t.Fatal("the peer has no groups with the offer inherit")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("none")), nil)))
	if g := groups(); len(g) != 0 {
		t.Errorf("the groups of the peer after the offer none: %v", g)
	}
}

// TestBridgeHostRule (S-413): the device of a user is the host of a bridge only while the user has an admin role.
func TestBridgeHostRule(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	ann := n.addUser("ann", "admin")
	office := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "office",
		DeviceId: ann.device, Endpoint: "office.example.org:51820"}
	if st := n.approveAll(ops(office), ann); st != "applied" {
		t.Fatalf("the bridge on the device of an admin: %s", st)
	}
	bridges := func() []string {
		m, err := statemodel.Model(context.Background(), n.db, n.f.payload.GetNetworkId(), "home.internal",
			statemodel.CanonicalAPIPort)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, b := range m.Bridges {
			out = append(out, b.Name)
		}
		return out
	}
	if b := bridges(); len(b) != 2 {
		t.Fatalf("the bridges: %v", b)
	}
	rv, err := Preview(context.Background(), n.db, n.owner.user, ops(&raftv1.SetUserRoles{UserId: ann.user}), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(rv.Warnings, "\n"); !strings.Contains(w, "WireGuard bridge office stops") {
		t.Errorf("the review of the role change: %v", rv.Warnings)
	}
	if st := n.approveAll(ops(&raftv1.SetUserRoles{UserId: ann.user}), ann); st != "applied" {
		t.Fatalf("the role of ann: %s", st)
	}
	if b := bridges(); len(b) != 1 || b[0] != "home" {
		t.Errorf("the bridges after ann lost the admin role: %v", b)
	}
}

// TestBridgeUndoAfterHold (S-414): the undo of a deleted bridge takes its pool and its address only while they are
// held for it; after the hold another bridge has them, and the undo is refused.
func TestBridgeUndoAfterHold(t *testing.T) {
	s := newWGNet(t, "none")
	n := s.adminNet
	ann := n.addUser("ann", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteWireGuardBridge{Id: s.home.Id}), nil)))
	n.now += 40 * s.day
	office := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "office",
		DeviceId: ann.device, Endpoint: "office.example.org:51820"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(office), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(s.home), nil)), "held")
}

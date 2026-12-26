package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestWireGuardViews (plan 58): the owner sees the bridges, the offers and all peers; a user without a role sees only
// the own peers and the offered bridges, and gets the configuration of only the own peers.
func TestWireGuardViews(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	bob, bobID := invite(t, alice, "bob")
	carol, _ := invite(t, alice, "carol")
	id := func(p string) string {
		v, err := ids.New(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	day := int64(24 * time.Hour / time.Millisecond)
	g := &raftv1.CreateGroup{Id: id(ids.Group), Name: "family"}
	home := &raftv1.PutWireGuardBridge{Id: id(ids.WireGuardBridge), Name: "home", DeviceId: alice.deviceID,
		Endpoint: "vpn.example.org:51820"}
	if _, err := alice.Submit(ctx, Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}), Op(home), Op(g),
		Op(&raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bobID}}),
		Op(&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: []string{home.Id}, Groups: "none",
			Approval: "none"})); err != nil {
		t.Fatal(err)
	}
	phone := &raftv1.AddWireGuardPeer{Id: id(ids.WireGuardPeer), BridgeId: home.Id, Name: "phone", OwnerUserId: bobID,
		PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	if _, err := bob.Submit(ctx, Op(phone)); err != nil {
		t.Fatal(err)
	}
	all, err := alice.WireGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all.GetRange4() != "10.99.0.0/16" || len(all.GetBridges()) != 1 || len(all.GetOffers()) != 1 ||
		len(all.GetPeers()) != 1 || all.GetPeers()[0].GetOwnerLogin() != "bob" {
		t.Fatalf("the view of the owner: %v", all)
	}
	own, err := bob.WireGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(own.GetPeers()) != 1 || len(own.GetBridges()) != 1 || len(own.GetOffers()) != 0 ||
		len(own.GetOffered()) != 1 || own.GetOffered()[0].GetBridge() != "home" || own.GetOffered()[0].GetApproval() != "none" {
		t.Fatalf("the view of bob: %v", own)
	}
	other, err := carol.WireGuard(ctx)
	if err != nil || len(other.GetPeers()) != 0 || len(other.GetBridges()) != 0 || len(other.GetOffered()) != 0 {
		t.Fatalf("the view of carol: %v %v", other, err)
	}
	// The bridge has no keys yet (its host did not record them): no configuration.
	if _, err := bob.WireGuardPeerConfig(ctx, phone.Id); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("the configuration without the key of the bridge: %v", err)
	}
	if _, err := carol.WireGuardPeerConfig(ctx, phone.Id); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("the configuration of the peer of another user: %v", err)
	}
	// S-412: an admin revokes a peer on the node that answers; the revocation stays on the node.
	if _, err := bob.RevokeWireGuardPeerLocal(ctx, phone.Id); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a local revocation by a user without a role: %v", err)
	}
	if _, err := alice.RevokeWireGuardPeerLocal(ctx, id(ids.WireGuardPeer)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("a local revocation of an unknown peer: %v", err)
	}
	if committed, err := alice.RevokeWireGuardPeerLocal(ctx, phone.Id); err != nil || committed {
		t.Errorf("the local revocation of a peer: committed %v, %v", committed, err)
	}
}

// TestWireGuardHelpers: the lookup by name (an active peer before an ended one with the same name), and the key of a
// new peer: the public key of the client, or a key pair of the frontend.
func TestWireGuardHelpers(t *testing.T) {
	v := &apiv1.ListWireGuardResponse{Bridges: []*apiv1.WireGuardBridgeInfo{{Id: "wgb_1", Name: "home"}},
		Peers: []*apiv1.WireGuardPeerInfo{{Id: "wgp_old", Name: "phone", State: "ended", EndedMs: 5},
			{Id: "wgp_new", Name: "phone", State: "active"}, {Id: "wgp_x", Name: "tab", State: "ended", EndedMs: 1},
			{Id: "wgp_y", Name: "tab", State: "ended", EndedMs: 9}}}
	if WireGuardBridgeByName(v, "home").GetId() != "wgb_1" || WireGuardBridgeByName(v, "x") != nil {
		t.Error("WireGuardBridgeByName")
	}
	if WireGuardPeerByName(v, "phone").GetId() != "wgp_new" || WireGuardPeerByName(v, "tab").GetId() != "wgp_y" {
		t.Error("WireGuardPeerByName")
	}
	op, private, err := RekeyWireGuardPeerOp("wgp_new", "")
	if err != nil || len(private) != 32 || !op.GetKeyByFrontend() {
		t.Fatalf("a key pair of the frontend: %v", err)
	}
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	if op, private, err := RekeyWireGuardPeerOp("wgp_new", " "+pub+"\n"); err != nil || private != nil ||
		op.GetKeyByFrontend() || op.GetPublicKey() != pub {
		t.Errorf("the key of the client: %v %v", op, err)
	}
	if _, _, err := RekeyWireGuardPeerOp("wgp_new", "AAAA"); err == nil {
		t.Error("a short key")
	}
}

// TestRenewAllWireGuardPeers (plan 68 §4.7, question 604): "Renew all my peers" renews the own peers that a renewal can
// extend (not a peer that waits for an approver, not an ended peer, not a peer of another owner) in one change set,
// so one step-up is sufficient. The state of a peer shows the end of its network access.
func TestRenewAllWireGuardPeers(t *testing.T) {
	v := &apiv1.ListWireGuardResponse{Peers: []*apiv1.WireGuardPeerInfo{
		{Id: "wgp_1", Name: "phone", OwnerLogin: "bob", State: "active"},
		{Id: "wgp_2", Name: "tablet", OwnerLogin: "bob", State: "access-ended"},
		{Id: "wgp_3", Name: "watch", OwnerLogin: "bob", State: "idle"},
		{Id: "wgp_4", Name: "old", OwnerLogin: "bob", State: "ended"},
		{Id: "wgp_5", Name: "new", OwnerLogin: "bob", State: "pending"},
		{Id: "wgp_6", Name: "other", OwnerLogin: "carol", State: "active"},
		{Id: "wgp_7", Name: "server", OwnerProfile: "servers", State: "active"},
	}}
	ops, err := RenewAllWireGuardPeers(v, "bob")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, op := range ops {
		got = append(got, op.GetRenewWireGuardPeer().GetId())
	}
	if want := "[wgp_1 wgp_2 wgp_3]"; fmt.Sprint(got) != want {
		t.Errorf("renew all: %v, want %s", got, want)
	}
	if _, err := RenewAllWireGuardPeers(v, "dave"); err == nil {
		t.Error("renew all without peers: no error")
	}
	end := time.Date(2026, 12, 26, 17, 30, 0, 0, time.Local).UnixMilli()
	for _, c := range []struct {
		p    *apiv1.WireGuardPeerInfo
		now  time.Time
		want string
	}{
		{&apiv1.WireGuardPeerInfo{State: "active", EndMs: end + 86_400_000, AccessEndMs: end},
			time.UnixMilli(end).Add(-10 * 24 * time.Hour), "active, network access until 2026-12-26"},
		{&apiv1.WireGuardPeerInfo{State: "access-ended", EndMs: end + 86_400_000, AccessEndMs: end},
			time.UnixMilli(end).Add(10 * 24 * time.Hour), "network access ended at 2026-12-26 (renew it)"},
	} {
		if got := WireGuardPeerStateAt(c.p, c.now); got != c.want {
			t.Errorf("the state: %q, want %q", got, c.want)
		}
	}
}

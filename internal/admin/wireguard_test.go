package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"connectrpc.com/connect"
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
}

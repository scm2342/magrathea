package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// TestWireGuardPeerAccessEnd (plan 68 §4.7, questions 596 and 604, CON-10, SEC-12): after the gate
// check/session-limit, a WireGuard peer of a user ends with the network access of the peer: its last confirmation plus
// the effective confirmation limit of its owner (the user, the groups of the user, the network). The bridge gets the
// earlier time; the view shows it and the state access-ended. The peer does not end in the state: a renewal (with its
// step-up) starts a new network access. The idle limit of a peer has the group layer too. Before the gate, nothing
// changes.
func TestWireGuardPeerAccessEnd(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	gw := e.enroll(e.makeUserToken(laptop, user, "auto"), "gw")
	posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR,
		devfeature.WireGuardBridge}})
	if _, err := gw.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: gw.id,
		Endpoint: "vpn.example.org:51820"}
	peer := &raftv1.AddWireGuardPeer{Id: mustID(ids.WireGuardPeer), BridgeId: bridge.Id, Name: "phone",
		OwnerUserId: user, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	group := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "contractors"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: (90 * 24 * time.Hour).Milliseconds(), PeersPerUser: 3}),
		admin.Op(bridge), admin.Op(peer), admin.Op(group),
		admin.Op(&raftv1.SetGroupMembers{GroupId: group.Id, UserIds: []string{user}}),
		admin.Op(&raftv1.SetPolicy{Text: "allow from wireguard:home to device:laptop tcp/22\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The group has a confirmation limit of 8 hours and an idle limit of 10 days (only a newer node writes them; the
	// owner of the fixture has no credentials for the refusal of question 603). The peer had its last confirmation 9
	// hours ago.
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	confirmed := now.Add(-9 * time.Hour).UnixMilli()
	if _, err := e.state.Exec(`UPDATE groups SET confirm_ms = 28800000, idle_ms = 864000000 WHERE id = ?`,
		group.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE wireguard_peers SET confirmed_ms = ?, seen_ms = 0 WHERE id = ?`, confirmed,
		peer.Id); err != nil {
		t.Fatal(err)
	}
	accessEnd := confirmed + (8 * time.Hour).Milliseconds()
	bridgeEnd := func() int64 {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bs := snap.bundles[gw.id].GetWireguardBridges()
		if len(bs) != 1 || len(bs[0].GetPeers()) != 1 {
			t.Fatalf("the bridges of the host: %v", bs)
		}
		return bs[0].GetPeers()[0].GetEndMs()
	}
	if got := bridgeEnd(); got != accessEnd {
		t.Errorf("the end of the peer on the bridge: %d, want the end of the network access %d", got, accessEnd)
	}
	v, err := e.srv.wireGuardView(ctx, user, false)
	if err != nil || len(v.GetPeers()) != 1 {
		t.Fatalf("the view: %v %v", v, err)
	}
	if p := v.GetPeers()[0]; p.GetAccessEndMs() != accessEnd || p.GetState() != "access-ended" {
		t.Errorf("the peer in the view: state %q, access end %d, want access-ended at %d", p.GetState(),
			p.GetAccessEndMs(), accessEnd)
	}
	// The idle limit with the group layer: 10 days of the group, not 30 days of the network.
	if at, err := statemodel.PeerIdleAt(ctx, e.state, peer.Id); err != nil ||
		at != confirmed+(10*24*time.Hour).Milliseconds() {
		t.Errorf("the idle time of the peer: %d %v, want the group limit of 10 days after %d", at, err, confirmed)
	}
	// The peer is not ended: the owner renews it (one change set for all own peers), and a new network access starts.
	if res := e.changeSet(laptop, admin.Op(&raftv1.RenewWireGuardPeer{Id: peer.Id})); res.Rejected() {
		t.Fatalf("the renewal after the end of the network access: %s", res.Reason)
	}
	var renewed int64
	if err := e.state.QueryRow(`SELECT confirmed_ms FROM wireguard_peers WHERE id = ?`, peer.Id).Scan(&renewed); err != nil {
		t.Fatal(err)
	}
	if got := bridgeEnd(); got != renewed+(8*time.Hour).Milliseconds() {
		t.Errorf("the end on the bridge after the renewal: %d, want %d", got, renewed+(8*time.Hour).Milliseconds())
	}
	if v, err := e.srv.wireGuardView(ctx, user, false); err != nil || v.GetPeers()[0].GetState() != "active" {
		t.Errorf("the peer after the renewal: %v %v", v, err)
	}
	// Before the gate: no end of the network access.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, statemodel.FeatureSessionLimit); err != nil {
		t.Fatal(err)
	}
	if at, err := statemodel.PeerAccessEnd(ctx, e.state, peer.Id); err != nil || at != 0 {
		t.Errorf("the end of the network access before the gate: %d %v", at, err)
	}
	if v, err := e.srv.wireGuardView(ctx, user, false); err != nil || v.GetPeers()[0].GetAccessEndMs() != 0 {
		t.Errorf("the view before the gate: %v %v", v, err)
	}
}

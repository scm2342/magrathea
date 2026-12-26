package mcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// The WireGuard functions of the fake (plan 58): one bridge home with one peer phone.
func (f *fake) WireGuard(context.Context) (*apiv1.ListWireGuardResponse, error) {
	return &apiv1.ListWireGuardResponse{Range4: "10.99.0.0/16", Range6: "fd99::/48", MaxLifetimeMs: 30 * 86_400_000,
		PeersPerUser: 7, Bridges: []*apiv1.WireGuardBridgeInfo{{Id: "wgb_1", Name: "home", HostName: "db", Hosted: true,
			Endpoint: "vpn.example.org:51820", Pool4: "10.99.0.0/24", Pool6: "fd99::/64", PublicKey: "AAAA"}},
		Peers: []*apiv1.WireGuardPeerInfo{{Id: "wgp_1", Name: "phone", Bridge: "home", OwnerLogin: "alice",
			State: "active", EndMs: 1, AccessEndMs: 1_798_300_000_000, Ip4: "10.99.0.2", Outdated: true}},
		Offered: []*apiv1.WireGuardOffered{{Bridge: "home", Groups: "none", Approval: "admin"}}}, f.auth()
}

func (f *fake) WireGuardPeerFile(_ context.Context, id string, private []byte) (string, error) {
	if id != "wgp_1" || private != nil {
		return "", fmt.Errorf("the file of %s", id)
	}
	return "[Interface]\n# PrivateKey = <the private key of this peer>\n", f.auth()
}

func (f *fake) AddWireGuardPeerOp(_ context.Context, s admin.WireGuardPeerSpec) (*raftv1.AddWireGuardPeer, []byte, error) {
	if s.Bridge != "home" {
		return nil, nil, fmt.Errorf("no WireGuard bridge %q", s.Bridge)
	}
	return &raftv1.AddWireGuardPeer{Id: "wgp_2", Name: s.Name, BridgeId: "wgb_1", OwnerUserId: "usr_1",
		PublicKey: s.PublicKey}, nil, f.auth()
}

// TestWireGuard (plan 58 step e): the reads (the view and the file without a private key) and the proposals; a new
// peer and a new key only with the public key of the client.
func TestWireGuard(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "list_wireguard", nil)
	if isErr {
		t.Fatal(out)
	}
	for _, w := range []string{`"max_lifetime":"30d"`, `"name":"home"`, `"name":"phone"`, `"outdated":true`,
		`"access_end":"2026-12-26T15:46:40Z"`,
		`"offered":[{"approval":"admin","bridge":"home"`} {
		if !strings.Contains(out, w) {
			t.Errorf("list_wireguard: no %s in %s", w, out)
		}
	}
	if out, isErr := cs.call(t, "get_wireguard_config", map[string]any{"peer": "phone"}); isErr ||
		!strings.Contains(out, "# PrivateKey") {
		t.Errorf("get_wireguard_config: %s", out)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	runCases(t, f, cs, []toolCase{
		{"propose_wireguard_range", map[string]any{"ipv4": "10.99.0.0/16", "ipv6": "fd99::/48"},
			`"setWireGuardRanges":{"cidr4":"10.99.0.0/16","cidr6":"fd99::/48"}`},
		{"propose_wireguard_gate", map[string]any{"max_lifetime_days": 30},
			`"setWireGuardGate":{"maxLifetimeMs":"2592000000","peersPerUser":7}`}, // S-423: the current quota
		{"propose_wireguard_gate", map[string]any{"max_lifetime_days": 30, "peers_per_user": 2},
			`"setWireGuardGate":{"maxLifetimeMs":"2592000000","peersPerUser":2}`},
		{"propose_wireguard_gate", map[string]any{"max_lifetime_days": 91}, ""},
		{"propose_wireguard_bridge_put", map[string]any{"name": "home", "host": "db", "endpoint": "vpn.example.org:51820"},
			`"putWireGuardBridge":{"id":"wgb_1","name":"home","deviceId":"dev_2","endpoint":"vpn.example.org:51820"}`},
		{"propose_wireguard_bridge_put", map[string]any{"name": "new", "host": "nope", "endpoint": "x:1"}, ""},
		{"propose_wireguard_bridge_remove", map[string]any{"name": "home"}, `"deleteWireGuardBridge":{"id":"wgb_1"}`},
		{"propose_wireguard_bridge_rekey", map[string]any{"name": "home"}, `"rekeyWireGuardBridge":{"id":"wgb_1"}`},
		{"propose_wireguard_offer", map[string]any{"group": "family", "bridges": []string{"home"}},
			`"setWireGuardOffer":{"targetKind":"group","targetId":"grp_family","bridgeIds":["wgb_1"],"groups":"none","approval":"admin"}`},
		{"propose_wireguard_offer", map[string]any{"group": "family"}, ""},
		{"propose_wireguard_peer_add", map[string]any{"name": "laptop", "bridge": "home", "public_key": key},
			`"addWireGuardPeer":{"id":"wgp_2","bridgeId":"wgb_1","name":"laptop","ownerUserId":"usr_1","publicKey":"` + key + `"}`},
		{"propose_wireguard_peer_add", map[string]any{"name": "laptop", "bridge": "home"}, ""},
		{"propose_wireguard_peer", map[string]any{"peer": "phone", "action": "renew"}, `"renewWireGuardPeer":{"id":"wgp_1"}`},
		{"propose_wireguard_peer", map[string]any{"peer": "phone", "action": "revoke"}, `"revokeWireGuardPeer":{"id":"wgp_1"}`},
		{"propose_wireguard_peer", map[string]any{"peer": "phone", "action": "approve"}, `"approveWireGuardPeer":{"id":"wgp_1"}`},
		{"propose_wireguard_peer", map[string]any{"peer": "phone", "action": "rekey", "public_key": key},
			`"rekeyWireGuardPeer":{"id":"wgp_1","publicKey":"` + key + `"}`},
		{"propose_wireguard_peer", map[string]any{"peer": "phone", "action": "rekey"}, ""},
		{"propose_wireguard_peer", map[string]any{"peer": "nope", "action": "renew"}, ""},
		// "Renew all my peers" (plan 68 §4.7, question 604): one change set, without a peer.
		{"propose_wireguard_peer", map[string]any{"action": "renew_all"}, `"renewWireGuardPeer":{"id":"wgp_1"}`},
		{"propose_wireguard_peer", map[string]any{"action": "renew"}, ""},
	})
}

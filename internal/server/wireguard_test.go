package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// TestWireGuardBundles (plan 58 §2, §3): the bundles of a network with a bridge and a peer. The destination that
// reports the device feature firewall-cidr gets the cidr rule of the peer, the route to the pool with the MTU 1280
// and the name of the peer; the gateway gets the WireGuard ranges for its NAT; the bridge identity has a bundle with
// only the rules of the peer.
func TestWireGuardBundles(t *testing.T) {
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
	for _, a := range []*agent{laptop, gw} {
		posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR}})
		if _, err := a.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
			Posture: posture, AgentVersion: Version})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: gw.id,
		Endpoint: "vpn.example.org:51820"}
	peer := &raftv1.AddWireGuardPeer{Id: mustID(ids.WireGuardPeer), BridgeId: bridge.Id, Name: "phone",
		OwnerUserId: user, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	route := &raftv1.PutRoute{Id: mustID(ids.Route), Name: "office", Cidrs: []string{"192.168.10.0/24"},
		Gateways: []*raftv1.RouteGateway{{DeviceId: gw.id, Weight: 1}}}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(90 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge), admin.Op(peer), admin.Op(route), admin.Op(&raftv1.SetPolicy{Text: "allow from wireguard:home to device:laptop tcp/22\n" +
			"allow from device:laptop to wireguard:home icmp\nallow from wireguard:home to route:office tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.acceptCarrier(gw)
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A host whose agent does not report the feature wireguard-bridge (for example Android) gets no bridge.
	if bs := snap.bundles[gw.id].GetWireguardBridges(); len(bs) != 0 {
		t.Fatalf("a bridge for a host without the feature wireguard-bridge: %v", bs)
	}
	posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR,
		devfeature.WireGuardBridge}})
	if _, err := gw.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	yml := string(snap.bundles[laptop.id].GetNebulaConfig())
	for _, want := range []string{"cidr: 10.99.0.0/24", "cidr: fd99::/64", "route: 10.99.0.0/24", "mtu: 1280"} {
		if !strings.Contains(yml, want) {
			t.Errorf("laptop: no %q in\n%s", want, yml)
		}
	}
	var names []string
	for _, r := range snap.bundles[laptop.id].GetDns().GetRecords() {
		names = append(names, r.GetName()+" "+r.GetValue())
	}
	if !slices.Contains(names, "phone.alice.home.internal 10.99.0.2") {
		t.Errorf("laptop zone view: %v", names)
	}
	if g := snap.bundles[gw.id].GetWireguardRanges(); !slices.Equal(g, []string{"10.99.0.0/16", "fd99::/48"}) {
		t.Errorf("gateway: WireGuard ranges %v", g)
	}
	if g := snap.bundles[laptop.id].GetWireguardRanges(); len(g) != 0 {
		t.Errorf("laptop: WireGuard ranges %v", g)
	}
	if snap.bundles[bridge.Id] != nil {
		t.Error("a bundle for the bridge identity: it is in the bundle of its host")
	}
	bs := snap.bundles[gw.id].GetWireguardBridges()
	if len(bs) != 1 || bs[0].GetBridgeId() != bridge.Id || bs[0].GetListenPort() != 51820 ||
		!slices.Equal(bs[0].GetPools(), []string{"10.99.0.0/24", "fd99::/64"}) || len(bs[0].GetPeers()) != 1 ||
		bs[0].GetPeers()[0].GetPublicKey() != peer.PublicKey || bs[0].GetPeers()[0].GetIp4() != "10.99.0.2" ||
		bs[0].GetPeers()[0].GetEndMs() == 0 {
		t.Fatalf("bridges of the host: %v", bs)
	}
	// The idle limit (plan 58 §6, ADR-0059): the bridge removes the peer at its idle time (30 days for a user device)
	// before its end (90 days).
	var end int64
	if err := e.state.QueryRow(`SELECT end_ms FROM wireguard_peers WHERE id = ?`, peer.Id).Scan(&end); err != nil {
		t.Fatal(err)
	}
	idleAt, err := statemodel.PeerIdleAt(ctx, e.state, peer.Id)
	if err != nil || idleAt == 0 || idleAt >= end {
		t.Fatalf("idle at %d (%v), end %d", idleAt, err, end)
	}
	if got := bs[0].GetPeers()[0].GetEndMs(); got != idleAt {
		t.Errorf("the end of the peer on the bridge: %d, want the idle time %d", got, idleAt)
	}
	if len(snap.bundles[laptop.id].GetWireguardBridges()) != 0 {
		t.Error("laptop has a bridge")
	}
	// The DNS of the bridge (plan 58 §5): the peer sees its own name and the laptop (the policy permits it to reach
	// the laptop), not the gateway.
	var peerNames []string
	recs := bs[0].GetDns().GetRecords()
	for _, i := range bs[0].GetPeers()[0].GetDnsRecords() {
		if int(i) >= len(recs) {
			t.Fatalf("peer record index %d of %d", i, len(recs))
		}
		peerNames = append(peerNames, recs[i].GetName()+" "+recs[i].GetType())
	}
	if bs[0].GetDns().GetZone() != "home.internal" || !slices.Contains(peerNames, "phone.alice.home.internal A") ||
		!slices.Contains(peerNames, "laptop.alice.home.internal A") || slices.Contains(peerNames, "gw.alice.home.internal A") {
		t.Errorf("the DNS view of the peer: %v", peerNames)
	}
	// AllowedIPs of the peer (plan 58 §4): the route that the policy gives to the peer, not the default route.
	if _, err := e.state.Exec(`UPDATE wireguard_bridges SET public_key = ? WHERE id = ?`,
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), bridge.Id); err != nil {
		t.Fatal(err)
	}
	if pc, err := e.srv.peerConfig(ctx, user, false, peer.Id); err != nil ||
		!slices.Contains(pc.GetAllowedIps(), "192.168.10.0/24") || slices.Contains(pc.GetAllowedIps(), "0.0.0.0/0") {
		t.Errorf("AllowedIPs: %v %v", pc.GetAllowedIps(), err)
	}
	byml := string(bs[0].GetNebulaConfig())
	if !strings.Contains(byml, "local_cidr: 10.99.0.0/24") || strings.Contains(byml, "host: any") ||
		!strings.Contains(byml, "route: 192.168.10.0/24") {
		t.Errorf("bridge identity:\n%s", byml)
	}
}

// TestWireGuardBridgeIdentity (plan 58 §9, ADR-0090): the host device records the keys of its bridge (signed with its
// device key) and gets the certificate of the bridge identity: the name is the bridge ID, the only group is
// mg:wireguard-bridge, the unsafe networks are the pools. Another device gets neither.
func TestWireGuardBridgeIdentity(t *testing.T) {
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
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: gw.id,
		Endpoint: "vpn.example.org:51820"}
	peer := &raftv1.AddWireGuardPeer{Id: mustID(ids.WireGuardPeer), BridgeId: bridge.Id, Name: "phone",
		OwnerUserId: user, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(30 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge), admin.Op(peer)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := func(a *agent) *signv1.Signed {
		s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
			NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: a.id, NebulaPubkey: pub,
			WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
			TimeMs:          time.Now().UnixMilli()}, a.signer)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: keys(gw)})); err == nil {
		t.Error("a device records the keys of another device")
	}
	if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: keys(laptop)})); err == nil {
		t.Error("a device that is not the host records keys")
	}
	if _, err := gw.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: keys(gw)})); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id})); err == nil {
		t.Error("a device that is not the host gets the certificate of the bridge identity")
	}
	r, err := gw.client.RenewWireGuardBridge(ctx, connect.NewRequest(&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCert())
	if c.Name() != bridge.Id || !slices.Equal(c.Groups(), []string{"mg:wireguard-bridge"}) ||
		fmt.Sprint(c.UnsafeNetworks()) != "[10.99.0.0/24 fd99::/64]" || !bytes.Equal(c.PublicKey(), pub) {
		t.Errorf("certificate: %s %v %v", c.Name(), c.Groups(), c.UnsafeNetworks())
	}
	// The views (plan 58 §4, §6): the owner sees the peer and gets the values of its configuration; another user
	// gets neither.
	v, err := e.srv.wireGuardView(ctx, user, false)
	if err != nil || len(v.GetPeers()) != 1 || len(v.GetBridges()) != 1 || len(v.GetOffers()) != 0 {
		t.Fatalf("the view of the owner: %v %v", v, err)
	}
	if p := v.GetPeers()[0]; p.GetBridge() != "home" || p.GetIp4() != "10.99.0.2" || p.GetState() != "active" ||
		p.GetOutdated() || p.GetIdleAtMs() == 0 {
		t.Errorf("the peer in the view: %v", p)
	}
	if b := v.GetBridges()[0]; b.GetPublicKey() == "" || b.GetPool4() != "10.99.0.0/24" || b.GetHostId() != gw.id {
		t.Errorf("the bridge in the view: %v", b)
	}
	if v, err := e.srv.wireGuardView(ctx, "usr_other", false); err != nil || len(v.GetPeers()) != 0 ||
		len(v.GetBridges()) != 0 {
		t.Errorf("the view of another user: %v %v", v, err)
	}
	pc, err := e.srv.peerConfig(ctx, user, false, peer.Id)
	if err != nil {
		t.Fatal(err)
	}
	if pc.GetAddress4() != "10.99.0.2/32" || pc.GetAddress6() != "fd99::2/128" || pc.GetDns4() != "10.99.0.1" ||
		pc.GetEndpoint() != "vpn.example.org:51820" || pc.GetMtu() != 1280 || pc.GetBridgePublicKey() == "" ||
		!slices.Contains(pc.GetAllowedIps(), "10.99.0.1/32") || slices.Contains(pc.GetAllowedIps(), "0.0.0.0/0") {
		t.Errorf("the configuration of the peer: %v", pc)
	}
	if _, err := e.srv.peerConfig(ctx, "usr_other", false, peer.Id); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("the configuration for another user: %v", err)
	}

	// A rekey (plan 58 §6): the bundle of the host asks for new keys until the host records them; a new WireGuard key
	// makes the configuration of the peer outdated.
	posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR,
		devfeature.WireGuardBridge}})
	if _, err := gw.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, admin.Op(&raftv1.RekeyWireGuardBridge{Id: bridge.Id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	rekeyed := func() bool {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bs := snap.bundles[gw.id].GetWireguardBridges()
		return len(bs) == 1 && bs[0].GetRekey()
	}
	if !rekeyed() {
		t.Error("no rekey in the bundle of the host")
	}
	pub, _, err = pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: gw.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{10}, 32)),
		TimeMs:          time.Now().UnixMilli() + 1}, gw.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s2})); err != nil {
		t.Fatal(err)
	}
	if rekeyed() {
		t.Error("a rekey in the bundle after the record of new keys")
	}
	if v, err := e.srv.wireGuardView(ctx, user, false); err != nil || len(v.GetPeers()) != 1 ||
		!v.GetPeers()[0].GetOutdated() {
		t.Errorf("the peer after a new key of the bridge: %v %v", v, err)
	}

	// S-408: a posture without the capability (one node writes it) does not take a bridge with recorded keys out of
	// the bundle of its host: the host would delete the keys.
	posture, _ = proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR}})
	if _, err := gw.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	if snap, err := e.srv.config(ctx); err != nil || len(snap.bundles[gw.id].GetWireguardBridges()) != 1 {
		t.Errorf("the bundle of the host without the capability: no bridge (%v)", err)
	}

	// The last handshakes of the peers (plan 58 §6): only the host reports them, only for the peers of the bridge.
	hs := time.Now().Add(-time.Minute).UnixMilli()
	report := func(a *agent, peerID string) error {
		_, err := a.client.ReportWireGuardContacts(ctx, connect.NewRequest(&apiv1.ReportWireGuardContactsRequest{
			BridgeId: bridge.Id, Contacts: []*apiv1.WireGuardContact{{PeerId: peerID, HandshakeMs: hs}}}))
		return err
	}
	if err := report(laptop, peer.Id); err == nil {
		t.Error("a device that is not the host reports the contacts of the bridge")
	}
	if err := report(gw, "wgp_x"); err == nil {
		t.Error("a contact of a peer that is not on the bridge")
	}
	if err := report(gw, peer.Id); err != nil {
		t.Fatal(err)
	}
	var seen int64
	if err := e.state.QueryRow(`SELECT seen_ms FROM wireguard_peers WHERE id = ?`, peer.Id).Scan(&seen); err != nil ||
		seen != hs {
		t.Errorf("seen_ms %d (%v), want %d", seen, err, hs)
	}
}

// TestWireGuardNodeBridge (plan 58 §9, question 491): a server node hosts a bridge with the gate of the routing on
// server nodes: it records the keys (signed with its node key), gets the certificate of the identity, and reports
// the contacts of the peers. A device can not get the certificate of the bridge of the node.
func TestWireGuardNodeBridge(t *testing.T) {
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
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", NodeId: e.srv.cfg.NodeID,
		Endpoint: "vpn.example.org:51820"}
	peer := &raftv1.AddWireGuardPeer{Id: mustID(ids.WireGuardPeer), BridgeId: bridge.Id, Name: "phone",
		OwnerUserId: user, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetNodeRouting{Enabled: true}),
		admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(30 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge), admin.Op(peer)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	wg := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if err := e.srv.NodeBridgeKeys(ctx, bridge.Id, pub, wg); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := e.state.QueryRow(`SELECT public_key FROM wireguard_bridges WHERE id = ?`, bridge.Id).Scan(&got); err != nil ||
		got != wg {
		t.Fatalf("the WireGuard key of the bridge: %q %v", got, err)
	}
	if _, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id})); err == nil {
		t.Error("a device gets the certificate of the bridge of the node")
	}
	pem, err := e.srv.NodeBridgeCertificate(ctx, bridge.Id)
	if err != nil {
		t.Fatal(err)
	}
	if c := parseCert(t, pem); c.Name() != bridge.Id || !bytes.Equal(c.PublicKey(), pub) {
		t.Errorf("certificate: %s", c.Name())
	}
	hs := time.Now().Add(-time.Minute).UnixMilli()
	if err := e.srv.NodeBridgeContacts(ctx, bridge.Id, []*apiv1.WireGuardContact{{PeerId: peer.Id,
		HandshakeMs: hs}}); err != nil {
		t.Fatal(err)
	}
	var seen int64
	if err := e.state.QueryRow(`SELECT seen_ms FROM wireguard_peers WHERE id = ?`, peer.Id).Scan(&seen); err != nil ||
		seen != hs {
		t.Errorf("seen_ms %d (%v), want %d", seen, err, hs)
	}
}

// TestBridgeRekeyBlocks (S-415): after new keys of a bridge, the blocklist has each certificate of its identity that
// was issued for the old Nebula key (from the replicated issue log and from the local one), not the new certificate.
func TestBridgeRekeyBlocks(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: laptop.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	keys := func(i byte, at time.Time) {
		t.Helper()
		pub, _, _ := pki.NewNebulaKey()
		s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
			NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: laptop.id, NebulaPubkey: pub,
			WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{i}, 32)),
			TimeMs:          at.UnixMilli()}, laptop.signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
			&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
			t.Fatal(err)
		}
	}
	renew := func() []byte {
		t.Helper()
		r, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
			&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
		if err != nil {
			t.Fatal(err)
		}
		h, err := parseCert(t, r.Msg.GetCert()).Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		fp, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	keys(9, time.Now())
	replicated := renew()
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	local := renew() // only in the local issue log of this node
	if res := e.changeSet(laptop, admin.Op(&raftv1.RekeyWireGuardBridge{Id: bridge.Id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	keys(8, time.Now().Add(time.Millisecond))
	fresh := renew()
	bl, err := e.srv.blocklist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	has := func(fp []byte) bool {
		return slices.ContainsFunc(bl, func(b []byte) bool { return bytes.Equal(b, fp) })
	}
	if !has(replicated) || !has(local) || has(fresh) {
		t.Errorf("the blocklist after the rekey: old %v and %v, new %v", has(replicated), has(local), has(fresh))
	}
}

// TestPeerRevokedLocal (S-412): a peer that this node revoked locally (without quorum) has its key in the revoked keys
// of its bridge in the bundle of the host; the replay does not send it to the cluster (the FSM knows only devices);
// the revocation stays until the state ends the peer.
func TestPeerRevokedLocal(t *testing.T) {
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
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: laptop.id,
		Endpoint: "vpn.example.org:51820"}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	peer := &raftv1.AddWireGuardPeer{Id: mustID(ids.WireGuardPeer), BridgeId: bridge.Id, Name: "phone",
		OwnerUserId: user, PublicKey: key}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(30 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge), admin.Op(peer)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, _ := pki.NewNebulaKey()
	s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: laptop.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		TimeMs:          time.Now().UnixMilli()}, laptop.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	revoked := func() []string {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bs := snap.bundles[laptop.id].GetWireguardBridges()
		if len(bs) != 1 {
			t.Fatalf("the bridges of the host: %d", len(bs))
		}
		return bs[0].GetRevokedKeys()
	}
	if r := revoked(); len(r) != 0 {
		t.Fatalf("revoked keys before the revocation: %v", r)
	}
	if err := e.srv.addLocalRevocation(ctx, peer.Id, []byte("a statement"), user); err != nil {
		t.Fatal(err)
	}
	if r := revoked(); !slices.Equal(r, []string{key}) {
		t.Errorf("the revoked keys of the bridge: %v", r)
	}
	if done, err := e.srv.replayRevocations(ctx); err != nil || done {
		t.Errorf("the replay of a local revocation of a peer: done %v, %v", done, err)
	}
	if res := e.changeSet(laptop, admin.Op(&raftv1.RevokeWireGuardPeer{Id: peer.Id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if open, err := e.srv.locallyRevoked(ctx); err != nil || open[peer.Id] {
		t.Errorf("the local revocation after the end of the peer: %v %v", open, err)
	}
}

// TestBridgeCertKeyRecordBetweenReads: as TestServiceCertKeyRecordBetweenReads for the identity of a bridge. A
// certificate of the old key never has the time of the record of the new key: else it is not in the blocklist.
func TestBridgeCertKeyRecordBetweenReads(t *testing.T) {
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
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: gw.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(30 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: gw.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		TimeMs:          time.Now().UnixMilli()}, gw.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	next, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	nextMs := (time.Now().UnixMilli()/1000 + 3) * 1000
	testHookKeyRead = func() {
		testHookKeyRead = nil
		if _, err := e.state.Exec(`UPDATE wireguard_bridges SET nebula_pubkey = ?, nebula_key_ms = ? WHERE id = ?`,
			next, nextMs, bridge.Id); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { testHookKeyRead = nil })
	r, err := gw.client.RenewWireGuardBridge(ctx, connect.NewRequest(&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
	if connect.CodeOf(err) == connect.CodeUnavailable {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCert())
	if issued := c.NotBefore().Add(pki.ClockTolerance).UnixMilli(); bytes.Equal(c.PublicKey(), pub) && issued >= nextMs {
		t.Errorf("the certificate of the old key is issued at %d, after the record of the new key at %d: it is not "+
			"blocked", issued, nextMs)
	}
}

// TestBridgeCertSignerClockKeyRecord: as TestServiceCertSignerClockKeyRecord for the identity of a bridge (S-415).
func TestBridgeCertSignerClockKeyRecord(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	e.srv.SetCAs(signerClockCA{e.srv.cfg.CA}, nil)
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	gw := e.enroll(e.makeUserToken(laptop, user, "auto"), "gw")
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: gw.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(30 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: gw.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		TimeMs:          time.Now().UnixMilli()}, gw.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	keyMs := (time.Now().UnixMilli()/1000 + 1) * 1000
	if _, err := e.state.Exec(`UPDATE wireguard_bridges SET nebula_key_ms = ? WHERE id = ?`, keyMs,
		bridge.Id); err != nil {
		t.Fatal(err)
	}
	r, err := gw.client.RenewWireGuardBridge(ctx, connect.NewRequest(&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCert())
	if issued := c.NotBefore().Add(pki.ClockTolerance).UnixMilli(); issued < keyMs {
		t.Errorf("the certificate is issued at %d, before the record of its key at %d", issued, keyMs)
	}
	old, err := e.srv.oldBridgeCerts(ctx, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != 0 {
		t.Errorf("the new certificate is blocked: %x", old)
	}
}

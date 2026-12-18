package fsm

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// bridgeKeys is a RECORD_WIREGUARD_BRIDGE_KEYS of the device of p for the bridge, signed by key, at the time ms.
func (n *adminNet) bridgeKeys(p party, key sign.Signer, bridge string, nebula []byte, wg string, ms int64) []byte {
	n.t.Helper()
	k := &signv1.WireGuardBridgeKeys{Version: 1, NetworkId: n.f.payload.GetNetworkId(), BridgeId: bridge,
		DeviceId: p.device, NebulaPubkey: nebula, WireguardPubkey: wg, TimeMs: ms}
	signed, err := sign.SignMessage(sign.PurposeWireGuardBridge, k, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_WIREGUARD_BRIDGE_KEYS,
		&raftv1.RecordWireGuardBridgeKeys{Keys: signed})
}

// TestWireGuardBridgeKeys (plan 58 §9, ADR-0090): the host device signs the Nebula key and the WireGuard key of its
// bridge; a node can not set them alone, another device can not, and an older statement does not replace a newer
// one. The entitlement of the bridge identity has the Nebula key, the name (the bridge ID), only the group
// mg:wireguard-bridge, and the pools as unsafe networks.
func TestWireGuardBridgeKeys(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	bob := n.addUser("bob")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home), nil)))
	if e, err := statemodel.Entitlement(ctx, n.db, home.Id); err != nil || e != nil {
		t.Fatalf("entitlement without keys: %v %v", e, err)
	}
	nebula := bytes.Repeat([]byte{3}, 32)
	ms := n.f.now.UnixMilli()
	for _, c := range []struct {
		name string
		cmd  []byte
		want string
	}{
		{"another device", n.bridgeKeys(bob, bob.key, home.Id, nebula, wgKey(8), ms), "host"},
		{"a wrong key", n.bridgeKeys(n.owner, bob.key, home.Id, nebula, wgKey(8), ms), "signature"},
		{"a short Nebula key", n.bridgeKeys(n.owner, n.owner.key, home.Id, nebula[:31], wgKey(8), ms), "Nebula key"},
		{"a bad WireGuard key", n.bridgeKeys(n.owner, n.owner.key, home.Id, nebula, "AAAA", ms), "public key"},
		{"no bridge", n.bridgeKeys(n.owner, n.owner.key, "wgb_x", nebula, wgKey(8), ms), "no bridge"},
	} {
		wantReject(t, n.apply(c.cmd), c.want)
	}
	mustApply(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, nebula, wgKey(8), ms)))
	var pub string
	if err := n.db.QueryRow(`SELECT public_key FROM wireguard_bridges WHERE id = ?`, home.Id).Scan(&pub); err != nil ||
		pub != wgKey(8) {
		t.Errorf("WireGuard key of the bridge: %q %v", pub, err)
	}
	// Not twice the same time, not older; a new key of a peer can not be the key of the bridge.
	wantReject(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, nebula, wgKey(9), ms)), "older")
	wantReject(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, bytes.Repeat([]byte{4}, 32), wgKey(9),
		ms-1000)), "older")
	e, err := statemodel.Entitlement(ctx, n.db, home.Id)
	if err != nil || e == nil {
		t.Fatalf("entitlement: %v %v", e, err)
	}
	if !e.GetOperational() || e.GetName() != home.Id || !bytes.Equal(e.GetNebulaPubkey(), nebula) ||
		!slices.Equal(e.GetGroups(), []string{policy.GroupWireGuardBridge}) ||
		!slices.Equal(e.GetUnsafeNetworks(), []string{"10.99.0.0/24", "fd99::/64"}) || len(e.GetNetworks()) != 2 ||
		e.GetMaxLifetimeMs() == 0 {
		t.Errorf("entitlement: %v", e)
	}
	// A suspended host: no certificate for the identity.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: n.owner.device,
		State: "suspended"}), nil)))
	if e, err := statemodel.Entitlement(ctx, n.db, home.Id); err != nil || e != nil {
		t.Errorf("entitlement of a bridge on a suspended device: %v %v", e, err)
	}
}

// TestReportPeerContact (plan 58 §6): a node records the last handshakes of the peers of a bridge: only peers of the
// bridge, only times that are not after the entry; a newer time replaces an older one. With the view of the connected
// devices off, the state keeps only the day.
func TestReportPeerContact(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(24 * time.Hour / time.Millisecond)
	bob := n.addUser("bob")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	phone := &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: "phone",
		OwnerUserId: bob.user, PublicKey: wgKey(1)}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home, phone), nil)))
	contact := func(bridge string, cs ...*raftv1.PeerContact) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_REPORT_PEER_CONTACT,
			&raftv1.ReportPeerContact{BridgeId: bridge, Contacts: cs})
	}
	seen := func() int64 {
		t.Helper()
		var ms int64
		if err := n.db.QueryRow(`SELECT seen_ms FROM wireguard_peers WHERE id = ?`, phone.Id).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	at := n.now + 5000 // after the entry: nodeCommand seals with n.now plus a counter
	for _, c := range []struct {
		name string
		cmd  []byte
		want string
	}{
		{"another peer", contact(home.Id, &raftv1.PeerContact{PeerId: "wgp_x", SeenMs: n.now}), "not a peer"},
		{"no bridge", contact("wgb_x", &raftv1.PeerContact{PeerId: phone.Id, SeenMs: n.now}), "no bridge"},
		{"no time", contact(home.Id, &raftv1.PeerContact{PeerId: phone.Id}), "time"},
		{"a future time", contact(home.Id, &raftv1.PeerContact{PeerId: phone.Id, SeenMs: at + 10*60*1000}), "after"},
		{"empty", contact(home.Id), "contacts"},
	} {
		wantReject(t, n.apply(c.cmd), c.want)
	}
	mustApply(t, n.apply(contact(home.Id, &raftv1.PeerContact{PeerId: phone.Id, SeenMs: n.now - 1000})))
	if got := seen(); got != n.now-1000 {
		t.Errorf("seen_ms %d, want %d", got, n.now-1000)
	}
	mustApply(t, n.apply(contact(home.Id, &raftv1.PeerContact{PeerId: phone.Id, SeenMs: n.now - 5000})))
	if got := seen(); got != n.now-1000 {
		t.Errorf("an older contact replaced the newer one: %d", got)
	}
	// The view of the connected devices off: only the day.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPresence{On: false}), nil)))
	if got := seen(); got != (n.now-1000)/day*day {
		t.Errorf("the view off keeps the time: %d", got)
	}
	n.now += 2 * day
	mustApply(t, n.apply(contact(home.Id, &raftv1.PeerContact{PeerId: phone.Id, SeenMs: n.now - 1000})))
	if got := seen(); got != (n.now-1000)/day*day {
		t.Errorf("seen_ms %d with the view off, want the day %d", got, (n.now-1000)/day*day)
	}
}

// TestPeerIdleAt (plan 58 §6, ADR-0059): a peer is idle at the idle limit of its owner after the day of its last
// contact or its last confirmation (the later one); a renewal confirms it again.
func TestPeerIdleAt(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	bob := n.addUser("bob")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	phone := &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: "phone",
		OwnerUserId: bob.user, PublicKey: wgKey(1)}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 90 * day, PeersPerUser: 3}, home, phone), nil)))
	var confirmed int64
	if err := n.db.QueryRow(`SELECT max(p.confirmed_ms, n.idle_start_ms) FROM wireguard_peers p JOIN networks n
		ON n.id = p.network_id WHERE p.id = ?`, phone.Id).Scan(&confirmed); err != nil {
		t.Fatal(err)
	}
	idleAt := func() int64 {
		t.Helper()
		at, err := statemodel.PeerIdleAt(ctx, n.db, phone.Id)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	// The default idle limit of user devices: 30 days after the confirmation (or the start of the limits).
	if got := idleAt(); got != confirmed+30*day {
		t.Errorf("idle at %d, want %d", got, confirmed+30*day)
	}
	seen := confirmed + 10*day + 5000
	if _, err := n.db.Exec(`UPDATE wireguard_peers SET seen_ms = ? WHERE id = ?`, seen, phone.Id); err != nil {
		t.Fatal(err)
	}
	if got := idleAt(); got != seen/day*day+30*day {
		t.Errorf("idle at %d after a contact, want %d", got, seen/day*day+30*day)
	}
	// The idle limit of the user (the minimum: 7 days).
	if _, err := n.db.Exec(`UPDATE users SET idle_ms = ? WHERE id = ?`, day, bob.user); err != nil {
		t.Fatal(err)
	}
	if got := idleAt(); got != seen/day*day+7*day {
		t.Errorf("idle at %d with the user limit, want %d", got, seen/day*day+7*day)
	}
	if _, err := n.db.Exec(`UPDATE users SET idle_ms = 0 WHERE id = ?`, bob.user); err != nil {
		t.Fatal(err)
	}
	if got := idleAt(); got != 0 {
		t.Errorf("idle at %d with the limit off", got)
	}
}

// TestRekeyWireGuardBridge (plan 58 §6): an admin asks for new keys of a bridge with keys; the record of new keys ends
// the request, and a new WireGuard key (not the first one) is the time after which the peer configurations are
// outdated.
func TestRekeyWireGuardBridge(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(24 * time.Hour / time.Millisecond)
	bob := n.addUser("bob")
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home), nil)))
	rekey := &raftv1.RekeyWireGuardBridge{Id: home.Id}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(rekey), nil)), "no keys")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RekeyWireGuardBridge{Id: "wgb_x"}), nil)), "no bridge")
	state := func() (rekeyMs, changedMs int64) {
		t.Helper()
		if err := n.db.QueryRow(`SELECT rekey_ms, key_changed_ms FROM wireguard_bridges WHERE id = ?`, home.Id).
			Scan(&rekeyMs, &changedMs); err != nil {
			t.Fatal(err)
		}
		return
	}
	nebula := bytes.Repeat([]byte{3}, 32)
	ms := n.f.now.UnixMilli()
	mustApply(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, nebula, wgKey(8), ms)))
	if r, c := state(); r != 0 || c != 0 {
		t.Fatalf("after the first keys: rekey %d, changed %d", r, c)
	}
	wantReject(t, n.apply(n.changeSet(bob, ops(rekey), nil)), "RekeyWireGuardBridge needs one of the roles")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(rekey), nil)))
	if r, _ := state(); r == 0 {
		t.Fatal("no rekey after RekeyWireGuardBridge")
	}
	// The same WireGuard key with a new Nebula key: the request ends, the peers keep their configuration.
	mustApply(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, bytes.Repeat([]byte{4}, 32), wgKey(8), ms+1)))
	if r, c := state(); r != 0 || c != 0 {
		t.Fatalf("after new keys with the same WireGuard key: rekey %d, changed %d", r, c)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(rekey), nil)))
	mustApply(t, n.apply(n.bridgeKeys(n.owner, n.owner.key, home.Id, bytes.Repeat([]byte{5}, 32), wgKey(9), ms+2)))
	if r, c := state(); r != 0 || c == 0 {
		t.Fatalf("after a new WireGuard key: rekey %d, changed %d", r, c)
	}
}

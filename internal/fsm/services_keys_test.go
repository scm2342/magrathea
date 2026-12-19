package fsm

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// serviceKeys is a RECORD_SERVICE_KEYS of the device for the identity, signed by key, at the time ms.
func (n *adminNet) serviceKeys(device string, key sign.Signer, identity string, nebula []byte, ms int64) []byte {
	n.t.Helper()
	k := &signv1.ServiceKeys{Version: 1, NetworkId: n.f.payload.GetNetworkId(), IdentityId: identity, DeviceId: device,
		NebulaPubkey: nebula, TimeMs: ms}
	signed, err := sign.SignMessage(sign.PurposeServiceKeys, k, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_SERVICE_KEYS,
		&raftv1.RecordServiceKeys{Keys: signed})
}

// TestServiceKeys (plan 61 §5): the host device signs the Nebula key of a service identity; a node can not set it
// alone, another device can not, an older statement does not replace a newer one, and the key of another host is
// refused. The entitlement of the identity has the key, the full name, the groups of the service and
// mg:device-service, and the lifetime of the profile of the host. A new device key of the host ends the key of the
// identity and moves the time from which the certificates are valid.
func TestServiceKeys(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	n.addProfileToken("tok-web1", "auto", 1)
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	var web1 string
	var webNebula []byte
	mustApply(t, n.apply(n.enroll("tok-web1", "web1", func(p *raftv1.EnrollDevice) {
		p.SigningPubkey, web1, webNebula = key.Public().Key, p.DeviceId, p.NebulaPubkey
	})))
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', 'device/service-proxy')`, web1, n.f.payload.GetNetworkId(),
		n.nodeID()); err != nil {
		t.Fatal(err)
	}
	g := n.group("share-git")
	svc := newID(t, ids.DeviceService, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetDeviceServices{Mode: ServicesProfiles},
		&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
			Groups: []string{g.Id}}), nil)))
	var identity string
	if err := n.db.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err != nil || e != nil {
		t.Fatalf("entitlement without a key: %v %v", e, err)
	}
	nebula := bytes.Repeat([]byte{3}, 32)
	ms := n.f.now.UnixMilli()
	for _, c := range []struct {
		name string
		cmd  []byte
		want string
	}{
		{"another device", n.serviceKeys(n.owner.device, n.owner.key, identity, nebula, ms), "not the host"},
		{"a wrong key", n.serviceKeys(web1, n.owner.key, identity, nebula, ms), "signature"},
		{"a short key", n.serviceKeys(web1, key, identity, nebula[:31], ms), "X25519"},
		{"a zero key", n.serviceKeys(web1, key, identity, make([]byte, 32), ms), "X25519"},
		{"the key of the host", n.serviceKeys(web1, key, identity, webNebula, ms), "in use"},
		{"no identity", n.serviceKeys(web1, key, "dsi_x", nebula, ms), "no service identity"},
		{"a future time", n.serviceKeys(web1, key, identity, nebula, ms+3600_000), "clock"},
	} {
		t.Run(c.name, func(t *testing.T) { wantReject(t, n.apply(c.cmd), c.want) })
	}
	mustApply(t, n.apply(n.serviceKeys(web1, key, identity, nebula, ms)))
	wantReject(t, n.apply(n.serviceKeys(web1, key, identity, bytes.Repeat([]byte{4}, 32), ms)), "older")
	var keyMs int64
	if err := n.db.QueryRow(`SELECT nebula_key_ms FROM service_identities WHERE id = ?`, identity).Scan(&keyMs); err != nil ||
		keyMs == 0 {
		t.Fatalf("nebula_key_ms %d %v", keyMs, err)
	}
	e, err := statemodel.Entitlement(ctx, n.db, identity)
	if err != nil || e == nil {
		t.Fatalf("entitlement: %v %v", e, err)
	}
	if !e.GetOperational() || e.GetKind() != statemodel.KindDeviceService || e.GetName() != "gitlab.web1.home.internal" ||
		!bytes.Equal(e.GetNebulaPubkey(), nebula) ||
		!slices.Equal(e.GetGroups(), []string{policy.GroupDeviceService, "share-git"}) || len(e.GetNetworks()) != 2 ||
		len(e.GetUnsafeNetworks()) != 0 || e.GetMaxLifetimeMs() == 0 {
		t.Errorf("entitlement: %v", e)
	}
	// A new device key of the host ends the key of the identity.
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mustApply(t, n.apply(n.rotation(web1, &signv1.RotateDeviceKeys{Version: 1, DeviceId: web1, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: n.now}, n.now, key,
		newSigner)))
	var after int64
	if err := n.db.QueryRow(`SELECT nebula_key_ms FROM service_identities WHERE id = ? AND nebula_pubkey IS NULL`,
		identity).Scan(&after); err != nil || after <= keyMs {
		t.Errorf("after the rotation: nebula_key_ms %d (before %d), %v", after, keyMs, err)
	}
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err != nil || e != nil {
		t.Errorf("entitlement after the rotation: %v %v", e, err)
	}
	// The old device key can not sign a new statement; the new one can.
	wantReject(t, n.apply(n.serviceKeys(web1, key, identity, nebula, ms+1)), "signature")
	mustApply(t, n.apply(n.serviceKeys(web1, newSigner, identity, nebula, ms+1)))
	// A suspended host: no entitlement.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: web1, State: "suspended"}), nil)))
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err != nil || e != nil {
		t.Errorf("entitlement of a service on a suspended host: %v %v", e, err)
	}
}

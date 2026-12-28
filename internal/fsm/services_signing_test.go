package fsm

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// serviceKeysV2 is serviceKeys with a signing key (ServiceKeys version 2, plan 71 §3).
func (n *adminNet) serviceKeysV2(device string, key sign.Signer, identity string, nebula, signing []byte, ms int64) []byte {
	n.t.Helper()
	k := &signv1.ServiceKeys{Version: 2, NetworkId: n.f.payload.GetNetworkId(), IdentityId: identity, DeviceId: device,
		NebulaPubkey: nebula, SigningPubkey: signing, TimeMs: ms}
	signed, err := sign.SignMessage(sign.PurposeServiceKeys, k, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_SERVICE_KEYS,
		&raftv1.RecordServiceKeys{Keys: signed})
}

// keyedService makes the service label on the new host name; it gives the host, its key and the identity.
func (n *adminNet) keyedService(name, label string) (device string, key sign.Signer, identity string) {
	n.t.Helper()
	device, _, key = n.keyedServiceHost(name)
	g := n.group("share-" + name)
	svc := newID(n.t, ids.DeviceService, n.f.now)
	mustApply(n.t, n.apply(n.changeSetV2(n.owner, ops(g, &raftv1.SetDeviceServices{Mode: ServicesProfiles},
		&raftv1.PutService{Id: svc, Name: label, HostIds: []string{device}, Ports: []uint32{443},
			Groups: []string{g.Id}}), v2{stepUp: true})))
	if err := n.db.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		n.t.Fatal(err)
	}
	return device, key, identity
}

func (n *adminNet) serviceSigningKey(identity string) []byte {
	n.t.Helper()
	var k []byte
	if err := n.db.QueryRow(`SELECT signing_pubkey FROM service_identities WHERE id = ?`, identity).Scan(&k); err != nil {
		n.t.Fatal(err)
	}
	return k
}

// TestServiceSigningKey (plan 71 §3): the host records the signing key of a service identity with its device key. A
// server node or another host can not; a key that is in use or has another type is refused. The entitlement has the key
// and the field service with the name of the host. The key ends with the Nebula key, at a rotation of the host and with
// a statement version 1; an old signing key does not come back with a new Nebula key.
func TestServiceSigningKey(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, key, identity := n.keyedService("web1", "gitlab")
	nebula, signing := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{5}, 32)
	ms := n.f.now.UnixMilli()
	for _, c := range []struct {
		name string
		cmd  []byte
		want string
	}{
		{"another device", n.serviceKeysV2(n.owner.device, n.owner.key, identity, nebula, signing, ms), "not the host"},
		{"a server node", n.serviceKeysV2(web1, n.f.node, identity, nebula, signing, ms), "signature"},
		{"a short key", n.serviceKeysV2(web1, key, identity, nebula, signing[:31], ms), "Ed25519"},
		{"a P-256 key", n.serviceKeysV2(web1, key, identity, nebula, append([]byte{4}, make([]byte, 64)...), ms), "Ed25519"},
		{"the device key of the host", n.serviceKeysV2(web1, key, identity, nebula, key.Public().Key, ms), "in use"},
		{"the key of a node", n.serviceKeysV2(web1, key, identity, nebula, n.f.node.Public().Key, ms), "in use"},
	} {
		t.Run(c.name, func(t *testing.T) { wantReject(t, n.apply(c.cmd), c.want) })
	}
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, nebula, signing, ms)))
	e, err := statemodel.Entitlement(context.Background(), n.db, identity)
	if err != nil || e == nil {
		t.Fatalf("the entitlement: %v %v", e, err)
	}
	if e.GetKind() != statemodel.KindDeviceService || !bytes.Equal(e.GetSigningPubkey(), signing) ||
		e.GetK8SService() != "gitlab.web1" || e.GetK8SPublicationId() != identity {
		t.Errorf("the entitlement: %v", e)
	}
	// Another identity can not have the same key.
	web2, key2, identity2 := n.keyedService("web2", "wiki")
	wantReject(t, n.apply(n.serviceKeysV2(web2, key2, identity2, bytes.Repeat([]byte{6}, 32), signing, ms)), "in use")

	// A new Nebula key needs a new signing key.
	wantReject(t, n.apply(n.serviceKeysV2(web1, key, identity, bytes.Repeat([]byte{7}, 32), signing, ms+1)), "new signing key")
	// An empty field removes the key; a statement version 1 (an older agent) too.
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, nebula, nil, ms+2)))
	if k := n.serviceSigningKey(identity); k != nil {
		t.Errorf("the key after an empty field: %x", k)
	}
	if e, err := statemodel.Entitlement(context.Background(), n.db, identity); err != nil || e.GetSigningPubkey() != nil ||
		e.GetK8SService() != "" || e.GetK8SPublicationId() != "" {
		t.Errorf("the entitlement without a signing key: %v %v", e, err)
	}
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, nebula, signing, ms+3)))
	mustApply(t, n.apply(n.serviceKeys(web1, key, identity, nebula, ms+4)))
	if k := n.serviceSigningKey(identity); k != nil {
		t.Errorf("the key after a statement version 1: %x", k)
	}
	// A new device key of the host ends both keys.
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, nebula, signing, ms+5)))
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mustApply(t, n.apply(n.rotation(web1, &signv1.RotateDeviceKeys{Version: 1, DeviceId: web1, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: n.now}, n.now, key,
		newSigner)))
	if k := n.serviceSigningKey(identity); k != nil {
		t.Errorf("the key after a rotation of the host: %x", k)
	}
}

// TestServiceSigningKeyNoRight (plan 71 §3): the state machine accepts no signature of the signing key of a service.
func TestServiceSigningKeyNoRight(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, key, identity := n.keyedService("web1", "gitlab")
	signing, _, _ := sign.GenerateEd25519()
	ms := n.f.now.UnixMilli()
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, bytes.Repeat([]byte{3}, 32), signing.Public().Key, ms)))
	wantReject(t, n.apply(n.serviceKeysV2(web1, signing, identity, bytes.Repeat([]byte{4}, 32), nil, ms+1)), "signature")
	thief := party{user: n.owner.user, key: signing, device: web1}
	if r := n.apply(n.changeSetV2(thief, ops(n.group("x")), v2{stepUp: true})); !r.Rejected() {
		t.Error("a change set with the signing key of a service")
	}
}

// TestServiceSigningKeyGate: while a node of an older release is in the network, version 2 is refused with the text of
// that release.
func TestServiceSigningKeyGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(FeatureServiceIdentitySigned)
	web1, key, identity := n.keyedService("web1", "gitlab")
	nebula, ms := bytes.Repeat([]byte{3}, 32), n.f.now.UnixMilli()
	wantReject(t, n.apply(n.serviceKeysV2(web1, key, identity, nebula, bytes.Repeat([]byte{5}, 32), ms)),
		"service keys: version 2, network ")
	mustApply(t, n.apply(n.serviceKeys(web1, key, identity, nebula, ms)))
}

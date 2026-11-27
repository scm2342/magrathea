package fsm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) rotation(device string, body *signv1.RotateDeviceKeys, timeMs int64, signers ...sign.Signer) []byte {
	s, err := sign.SignMessage(sign.PurposeRotate, body, signers...)
	if err != nil {
		n.t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.RotateDeviceKeys{Rotation: s, TimeMs: timeMs})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ROTATE_DEVICE_KEYS,
		Payload: payload, Signer: device})
	return data
}

func TestRotateDeviceKeys(t *testing.T) {
	n := newAdminNet(t)
	dev := n.owner.device
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	body := func(edit func(*signv1.RotateDeviceKeys)) *signv1.RotateDeviceKeys {
		b := &signv1.RotateDeviceKeys{Version: 1, DeviceId: dev, KeyEpoch: 1, NewNebulaPubkey: nk.PublicKey().Bytes(),
			NewSigningPubkey: newSigner.Public().Key, TimeMs: n.now}
		if edit != nil {
			edit(b)
		}
		return b
	}
	other, _, _ := sign.GenerateEd25519()
	both := []sign.Signer{n.owner.key, newSigner}
	wantReject(t, n.apply(n.rotation(dev, body(nil), n.now, n.owner.key)), "signature")
	wantReject(t, n.apply(n.rotation(dev, body(nil), n.now, newSigner)), "signature")
	wantReject(t, n.apply(n.rotation(dev, body(nil), n.now, other, newSigner)), "signature")
	wantReject(t, n.apply(n.rotation("dev_other", body(nil), n.now, both...)), "signer is not the device")
	wantReject(t, n.apply(n.rotation(dev, body(func(b *signv1.RotateDeviceKeys) { b.KeyEpoch = 2 }), n.now, both...)), "key epoch 2")
	wantReject(t, n.apply(n.rotation(dev, body(nil), n.now+10*60*1000, both...)), "clock difference")
	wantReject(t, n.apply(n.rotation(dev, body(func(b *signv1.RotateDeviceKeys) { b.NewNebulaPubkey = []byte{1} }), n.now, both...)), "new keys")
	wantReject(t, n.apply(n.rotation(dev, body(func(b *signv1.RotateDeviceKeys) { b.NewSigningPubkey = n.owner.key.Public().Key }),
		n.now, n.owner.key)), "old key")

	var oldIP string
	_ = n.db.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, dev).Scan(&oldIP)
	rot := n.rotation(dev, body(nil), n.now, both...)
	mustApply(t, n.apply(rot))
	var nebula, signing, keyID []byte
	var epoch uint64
	var ip string
	if err := n.db.QueryRow(`SELECT nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, ip4 FROM devices WHERE id = ?`, dev).
		Scan(&nebula, &signing, &keyID, &epoch, &ip); err != nil {
		t.Fatal(err)
	}
	id := newSigner.Public().ID()
	if !bytes.Equal(nebula, nk.PublicKey().Bytes()) || !bytes.Equal(signing, newSigner.Public().Key) ||
		!bytes.Equal(keyID, id[:]) || epoch != 1 || ip != oldIP {
		t.Errorf("device after the rotation: epoch %d, ip %s", epoch, ip)
	}
	// A replay has the old epoch.
	wantReject(t, n.apply(rot), "key epoch 1, want 2")
	// The old key can not sign the next rotation.
	next, _, _ := sign.GenerateEd25519()
	nk2, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b2 := body(func(b *signv1.RotateDeviceKeys) {
		b.KeyEpoch, b.NewSigningPubkey, b.NewNebulaPubkey = 2, next.Public().Key, nk2.PublicKey().Bytes()
	})
	wantReject(t, n.apply(n.rotation(dev, b2, n.now, n.owner.key, next)), "signature")
	// A new key of another device is refused.
	n.addProfileToken("srv", "auto", 0)
	var dbKey []byte
	mustApply(t, n.apply(n.enroll("srv", "db", func(p *raftv1.EnrollDevice) { dbKey = p.NebulaPubkey })))
	b3 := body(func(b *signv1.RotateDeviceKeys) {
		b.KeyEpoch, b.NewSigningPubkey, b.NewNebulaPubkey = 2, next.Public().Key, dbKey
	})
	wantReject(t, n.apply(n.rotation(dev, b3, n.now, newSigner, next)), "in use")
	mustApply(t, n.apply(n.rotation(dev, b2, n.now, newSigner, next)))
	// Change sets of the owner now need the new key.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.group("eng")), nil)), "signature")
	n.owner.key = next
	// A revoked device can not rotate.
	var db string
	_ = n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&db)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: db, State: "revoked"}), nil)))
	wantReject(t, n.apply(n.rotation(db, &signv1.RotateDeviceKeys{Version: 1, DeviceId: db, KeyEpoch: 1,
		NewNebulaPubkey: make([]byte, 32), NewSigningPubkey: other.Public().Key, TimeMs: n.now}, n.now, other)), "revoked")
}

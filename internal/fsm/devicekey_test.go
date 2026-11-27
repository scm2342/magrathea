package fsm

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestDeviceKeyP256 (plan 28, ADR-0039): a device signing key in ECDSA P-256 (the Android Keystore), behind the
// feature gate: enrollment, a key rotation to P-256, and a change set that the P-256 key signs.
func TestDeviceKeyP256(t *testing.T) {
	n := newAdminNet(t)
	p256 := func() sign.Signer {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return sign.NewP256Signer(k)
	}
	phone, owner := p256(), p256()
	n.addProfileToken("phones", "auto", 0)
	withKey := func(k []byte) func(*raftv1.EnrollDevice) {
		return func(p *raftv1.EnrollDevice) { p.SigningPubkey = k }
	}
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rot := &signv1.RotateDeviceKeys{Version: 1, DeviceId: n.owner.device, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: owner.Public().Key, TimeMs: n.now}

	// Before all nodes have the feature: rejected by all nodes.
	wantReject(t, n.apply(n.enroll("phones", "phone", withKey(phone.Public().Key))), "needs a newer Magrathea")
	wantReject(t, n.apply(n.rotation(n.owner.device, rot, n.now, n.owner.key, owner)), "needs a newer Magrathea")
	n.enableAll()

	// A point that is not on the curve, and other sizes.
	bad := append([]byte{}, phone.Public().Key...)
	bad[64] ^= 1
	for _, k := range [][]byte{bad, make([]byte, 33), bad[:64]} {
		wantReject(t, n.apply(n.enroll("phones", "phone", withKey(k))), "signing key")
	}
	mustApply(t, n.apply(n.enroll("phones", "phone", withKey(phone.Public().Key))))

	// The owner device rotates from Ed25519 to P-256; then the P-256 key signs a change set.
	mustApply(t, n.apply(n.rotation(n.owner.device, rot, n.now, n.owner.key, owner)))
	n.owner.key = owner
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 86_400_000}), nil)))
}

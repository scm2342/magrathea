package sign

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// P256KeySize is the size of an uncompressed P-256 point: the signing key of an Android device (ADR-0039).
const P256KeySize = 65

// ErrDeviceKey means that the bytes are not a signing key of a device.
var ErrDeviceKey = errors.New("sign: a device signing key is Ed25519 (32 bytes) or ECDSA P-256 (an uncompressed point, 65 bytes)")

// DeviceKey returns the signing key of a device from the stored bytes: 32 bytes are Ed25519, 65 bytes are an
// uncompressed P-256 point (the Android Keystore, ADR-0039). The algorithm comes from the size; the state stores
// only the bytes. Bytes of another size give a key that verifies nothing.
func DeviceKey(b []byte) PublicKey {
	if len(b) == P256KeySize {
		return PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256, Key: b}
	}
	return PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: b}
}

// CheckDeviceKey checks that b is a signing key of a device; a P-256 key must be a point on the curve.
func CheckDeviceKey(b []byte) error {
	switch len(b) {
	case ed25519.PublicKeySize:
		return nil
	case P256KeySize:
		if _, err := ecdsa.ParseUncompressedPublicKey(p256(), b); err != nil {
			return ErrDeviceKey
		}
		return nil
	}
	return ErrDeviceKey
}

type p256Signer struct {
	k   *ecdsa.PrivateKey
	pub PublicKey
}

// NewP256Signer returns a signer for a P-256 key in memory (tests; on Android, the Keystore signs).
func NewP256Signer(k *ecdsa.PrivateKey) Signer {
	b, _ := k.PublicKey.Bytes()
	return &p256Signer{k: k, pub: PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256, Key: b}}
}

func (s *p256Signer) Public() PublicKey { return s.pub }

func (s *p256Signer) Sign(msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, s.k, sum[:])
}

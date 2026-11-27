package sign

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"
)

func TestDeviceKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(p256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := NewP256Signer(k)
	pub := p.Public().Key
	if len(pub) != P256KeySize || CheckDeviceKey(pub) != nil {
		t.Fatalf("P-256 key %d bytes: %v", len(pub), CheckDeviceKey(pub))
	}
	ed, _, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckDeviceKey(ed.Public().Key); err != nil {
		t.Fatal(err)
	}
	// Not on the curve, and wrong sizes.
	bad := append([]byte{}, pub...)
	bad[64] ^= 1
	for _, b := range [][]byte{bad, pub[:64], make([]byte, 33), nil} {
		if CheckDeviceKey(b) == nil {
			t.Fatalf("%d bytes accepted", len(b))
		}
	}
	// The stored bytes give the algorithm: both keys verify their requests.
	for _, s := range []Signer{p, ed} {
		signed, err := Sign(PurposeEnroll, []byte("body"), s)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyAll(PurposeEnroll, signed, DeviceKey(s.Public().Key)); err != nil {
			t.Fatalf("%v: %v", s.Public().Algorithm, err)
		}
	}
}

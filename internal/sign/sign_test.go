package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

func newSigner(t *testing.T) Signer {
	t.Helper()
	s, _, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignVerifyRoundTrip(t *testing.T) {
	a := newSigner(t)
	s, err := Sign(PurposeManifest, []byte("body"), a)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAll(PurposeManifest, s, a.Public()); err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
}

func TestWrongPurposeFails(t *testing.T) {
	a := newSigner(t)
	s, _ := Sign(PurposeSession, []byte("body"), a)
	if err := VerifyAll(PurposeManifest, s, a.Public()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature for another purpose accepted: %v", err)
	}
}

func TestChangedBodyFails(t *testing.T) {
	a := newSigner(t)
	s, _ := Sign(PurposeChangeSet, []byte("body"), a)
	s.Body = []byte("bodx")
	if err := VerifyAll(PurposeChangeSet, s, a.Public()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed body accepted: %v", err)
	}
}

func TestInvalidSignatureOfKnownKeyRejectsAll(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	s, _ := Sign(PurposeManifest, []byte("body"), a, b)
	s.Signatures[1].Signature[0] ^= 0xff
	if _, err := Verify(PurposeManifest, s, NewKeySet(a.Public(), b.Public())); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("object with one bad signature of a known key accepted: %v", err)
	}
}

func TestUnknownKeysIgnoredAndDuplicatesCountOnce(t *testing.T) {
	a, stranger := newSigner(t), newSigner(t)
	s, _ := Sign(PurposeManifest, []byte("body"), a, a, stranger)
	ids, err := Verify(PurposeManifest, s, NewKeySet(a.Public()))
	if err != nil || len(ids) != 1 || ids[0] != a.Public().ID() {
		t.Fatalf("ids = %v, err = %v", ids, err)
	}
	if err := VerifyThreshold(PurposeManifest, s, []PublicKey{a.Public(), newSigner(t).Public()}, 2); !errors.Is(err, ErrMissingSignatures) {
		t.Fatalf("a duplicate signature counted twice: %v", err)
	}
}

func TestThresholdMajority(t *testing.T) {
	v := []Signer{newSigner(t), newSigner(t), newSigner(t)}
	keys := []PublicKey{v[0].Public(), v[1].Public(), v[2].Public()}
	two, _ := Sign(PurposeManifest, []byte("m"), v[0], v[2])
	one, _ := Sign(PurposeManifest, []byte("m"), v[1])
	if err := VerifyThreshold(PurposeManifest, two, keys, Majority(3)); err != nil {
		t.Fatalf("2 of 3: %v", err)
	}
	if err := VerifyThreshold(PurposeManifest, one, keys, Majority(3)); !errors.Is(err, ErrMissingSignatures) {
		t.Fatalf("1 of 3 accepted: %v", err)
	}
	if Majority(1) != 1 || Majority(2) != 2 || Majority(4) != 3 || Majority(5) != 3 {
		t.Fatal("Majority")
	}
}

func TestVerifyAllNeedsEachKey(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	s, _ := Sign(PurposeRotate, []byte("rotation"), a)
	if err := VerifyAll(PurposeRotate, s, a.Public(), b.Public()); !errors.Is(err, ErrMissingSignatures) {
		t.Fatalf("missing signature accepted: %v", err)
	}
	if err := VerifyAll(PurposeRotate, s); !errors.Is(err, ErrMissingSignatures) {
		t.Fatalf("empty requirement accepted: %v", err)
	}
}

func TestAlgorithmMismatchFails(t *testing.T) {
	a := newSigner(t)
	s, _ := Sign(PurposeManifest, []byte("body"), a)
	s.Signatures[0].Algorithm = signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256
	if err := VerifyAll(PurposeManifest, s, a.Public()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("algorithm mismatch accepted: %v", err)
	}
}

type p256Signer struct{ k *ecdsa.PrivateKey }

func (s p256Signer) Public() PublicKey {
	b, _ := s.k.PublicKey.Bytes()
	return PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256, Key: b}
}
func (s p256Signer) Sign(msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, s.k, sum[:])
}

func TestP256(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps := p256Signer{k}
	s, _ := Sign(PurposeApproval, []byte("approval"), ps)
	if err := VerifyAll(PurposeApproval, s, ps.Public()); err != nil {
		t.Fatalf("P-256: %v", err)
	}
	s.Body = []byte("approvax")
	if err := VerifyAll(PurposeApproval, s, ps.Public()); err == nil {
		t.Fatal("P-256: changed body accepted")
	}
}

func TestLimits(t *testing.T) {
	a := newSigner(t)
	if _, err := Sign(PurposeManifest, make([]byte, MaxBodySize+1), a); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("large body: %v", err)
	}
	s := &signv1.Signed{Body: []byte("x")}
	for range MaxSignatures + 1 {
		s.Signatures = append(s.Signatures, &signv1.Signature{})
	}
	if _, err := Verify(PurposeManifest, s, NewKeySet(a.Public())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("too many signatures: %v", err)
	}
}

func TestVerifyAndUnmarshalParsesOnlyAfterVerification(t *testing.T) {
	a := newSigner(t)
	s, err := SignMessage(PurposeSession, &signv1.Session{SessionId: "ses_1"}, a)
	if err != nil {
		t.Fatal(err)
	}
	var got signv1.Session
	check := func(s *signv1.Signed) error { return VerifyAll(PurposeSession, s, a.Public()) }
	if err := VerifyAndUnmarshal(s, check, &got); err != nil || got.GetSessionId() != "ses_1" {
		t.Fatalf("got %v, %v", &got, err)
	}
	s.Body = append(s.Body, 0x08, 0x01) // valid protobuf, but not signed
	got = signv1.Session{}
	if err := VerifyAndUnmarshal(s, check, &got); err == nil || proto.Equal(&got, &signv1.Session{SessionId: "ses_1", Version: 1}) {
		t.Fatalf("unsigned change parsed: %v", err)
	}
}

func TestMessageDomainSeparation(t *testing.T) {
	// "a" + body "\x00b" must differ from "a\x00" ... the purpose is followed by one 0x00 and purposes have no 0x00.
	if string(Message("ab", []byte("c"))) == string(Message("a", []byte("bc"))) {
		t.Fatal("ambiguous message")
	}
}

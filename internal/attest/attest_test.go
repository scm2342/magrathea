package attest

import (
	"bytes"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func TestSignVerifyAndStore(t *testing.T) {
	s, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := sign.GenerateEd25519()
	pub, otherPub := s.Public(), other.Public()
	fp := bytes.Repeat([]byte{7}, 32)
	h := [32]byte{1, 2, 3}
	st := NewStore(s, fp, "nod_a")
	for i := uint64(1); i <= 6; i++ {
		if err := st.Record(i*1024, h); err != nil {
			t.Fatal(err)
		}
	}
	if st.Get(1024) != nil || st.Get(2048) != nil || st.Get(3*1024) == nil || st.Get(6*1024) == nil {
		t.Fatal("the store does not keep the last 4 attestations")
	}
	signed := &signv1.Signed{}
	if err := proto.Unmarshal(st.Get(6*1024), signed); err != nil {
		t.Fatal(err)
	}
	got, err := Verify(signed, fp, "nod_a", 6*1024, pub)
	if err != nil || got != h {
		t.Fatalf("verify: %x %v", got, err)
	}
	for name, check := range map[string]func() error{
		"another key":     func() error { _, err := Verify(signed, fp, "nod_a", 6*1024, otherPub); return err },
		"another node":    func() error { _, err := Verify(signed, fp, "nod_b", 6*1024, pub); return err },
		"another index":   func() error { _, err := Verify(signed, fp, "nod_a", 5*1024, pub); return err },
		"another network": func() error { _, err := Verify(signed, bytes.Repeat([]byte{8}, 32), "nod_a", 6*1024, pub); return err },
	} {
		if check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

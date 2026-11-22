package sign

import (
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

func FuzzParseRequestHeader(f *testing.F) {
	f.Add("v=1;k=AAAAAAAAAAAAAAAAAAAAAA;a=1;t=1;n=AAAAAAAAAAAAAAAAAAAAAA;d=node;s=AA")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		h, err := ParseRequestHeader(s)
		if err != nil {
			return
		}
		// A parsed header encodes again to a header that parses to the same value.
		h2, err := ParseRequestHeader(h.String())
		if err != nil || h2.String() != h.String() {
			t.Fatalf("round trip: %q -> %q (%v)", s, h.String(), err)
		}
	})
}

func FuzzVerify(f *testing.F) {
	s, _, err := GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	good, _ := Sign(PurposeManifest, []byte("body"), s)
	b, _ := proto.Marshal(good)
	f.Add(b)
	ks := NewKeySet(s.Public())
	f.Fuzz(func(t *testing.T, data []byte) {
		var obj signv1.Signed
		if proto.Unmarshal(data, &obj) != nil {
			return
		}
		ids, err := Verify(PurposeManifest, &obj, ks)
		// Only the exact signed body can verify.
		if err == nil && len(ids) > 0 && string(obj.GetBody()) != "body" {
			t.Fatalf("forged body verified: %q", obj.GetBody())
		}
	})
}

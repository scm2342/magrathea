package manifest

import (
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func FuzzAppend(f *testing.F) {
	s, _, err := sign.GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	m := &signv1.Manifest{NetworkId: "net_1", Nodes: []*signv1.ManifestNode{{Id: "a", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key}}}
	body, _ := First(m)
	v1, _ := sign.Sign(sign.PurposeManifest, body, s)
	fp := Fingerprint(v1)
	seed, _ := proto.Marshal(v1)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := New(v1, fp)
		if err != nil {
			t.Fatal(err)
		}
		var next signv1.Signed
		if proto.Unmarshal(data, &next) != nil {
			return
		}
		// Without the voter key, the fuzzer cannot make a valid signature: nothing may be accepted.
		if err := c.Append(&next); err == nil {
			t.Fatalf("unsigned manifest accepted: %x", next.GetBody())
		}
	})
}

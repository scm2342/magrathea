package nodejoin

import (
	"crypto/ed25519"
	"strings"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// request returns the text of a node request that key signed, with api as the key in the request.
func request(t testing.TB, key ed25519.PrivateKey, api ed25519.PublicKey) string {
	t.Helper()
	signed, err := sign.SignMessage(sign.PurposeNodeJoin, &signv1.NodeJoinRequest{Version: 1, NodeId: "nod_1", Name: "n2",
		ApiPubkey: api}, sign.NewEd25519Signer(key))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return Encode(raw)
}

// TestParse: a request with the signature of its own key; a request that another key signed, and texts that are not
// requests, are refused.
func TestParse(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	if _, req, err := Parse(" " + request(t, priv, pub) + "\n"); err != nil || req.GetName() != "n2" {
		t.Fatalf("a valid request: %v %v", req, err)
	}
	for name, text := range map[string]string{
		"another key": request(t, other, pub), "no prefix": "AAAA", "not base64": Prefix + "!!",
		"not a message": Prefix + "AAAA", "empty": Prefix,
	} {
		if _, _, err := Parse(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzParse (E-04, SR-2026-12-02): an admin pastes the request text of a new node. Parse must not panic with any text,
// and it accepts only a request with a valid signature of the key in the request.
func FuzzParse(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	f.Add(request(f, priv, pub))
	f.Add(Prefix + "AAAA")
	f.Add(Prefix)
	f.Add("MGJ1:" + strings.Repeat("A", 10))
	f.Fuzz(func(t *testing.T, s string) {
		signed, req, err := Parse(s)
		if err != nil {
			return
		}
		if err := sign.VerifyAll(sign.PurposeNodeJoin, signed, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: req.GetApiPubkey()}); err != nil {
			t.Fatalf("accepted without a valid signature: %v", err)
		}
	})
}

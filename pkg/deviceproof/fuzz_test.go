package deviceproof_test

import (
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
)

// FuzzVerifyProof (plan 79 §4.11): each text gives a result or an error with a reason, never a panic; a result only
// for a proof that a majority of the voters and the key of the device signed.
func FuzzVerifyProof(f *testing.F) {
	n := newNetwork(f)
	now := time.Now()
	dev, _, _ := sign.GenerateEd25519()
	key := dev.Public().Key
	good := n.proof(f, proofCase{signer: dev, statements: []*signv1.Signed{n.statement(f, "n1", nil, key, 2, now),
		n.statement(f, "n2", nil, key, 2, now)}}, now, nonce(0))
	f.Add(good, []byte(nil))
	f.Add(good[:len(good)-3], []byte("x"))
	f.Add("MGD1:", []byte(nil))
	f.Fuzz(func(t *testing.T, text string, d []byte) {
		v, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v2, Audience: audience,
			Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if len(d) == 0 {
			d = data("the key of wonko")
		}
		res, err := v.Verify(text, d)
		if err != nil {
			if res != nil || deviceproof.ReasonOf(err) == "" {
				t.Fatalf("%+v %v", res, err)
			}
			return
		}
		if res.DeviceID != deviceID || res.KeyID != dev.Public().ID().String() || len(res.Voters) < 2 {
			t.Fatalf("a result of a proof that is not of the device: %+v", res)
		}
	})
}

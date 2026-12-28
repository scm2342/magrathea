package idstatement

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
	"google.golang.org/protobuf/proto"
)

// TestCheck (plan 71 §4): only a statement of a node of the newest manifest, for the own network, keys, field service
// and identity is valid.
func TestCheck(t *testing.T) {
	cur := &signv1.Manifest{}
	if err := proto.Unmarshal(signedtest.Manifest().GetBody(), cur); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	base := signedtest.NewStatement(now)
	want := Want{Nebula: base.GetNebulaPubkey(), Signing: base.GetSigningPubkey(), Service: base.GetService(),
		Publication: base.GetPublicationId()}
	end, err := Check(signedtest.Statement(base, signedtest.NodeKey()), cur, want)
	if err != nil || end.UnixMilli() != base.GetNotAfterMs() {
		t.Fatalf("a valid statement: %v %v", end, err)
	}
	for name, c := range map[string]struct {
		change func(*signv1.ServiceIdKey)
		key    ed25519.PrivateKey
	}{
		"another network":                        {func(s *signv1.ServiceIdKey) { s.NetworkId = "net_other" }, signedtest.NodeKey()},
		"another node":                           {func(s *signv1.ServiceIdKey) { s.NodeId = "nod_other" }, signedtest.NodeKey()},
		"the service of another host":            {func(s *signv1.ServiceIdKey) { s.Service = "gitlab.web2" }, signedtest.NodeKey()},
		"another identity":                       {func(s *signv1.ServiceIdKey) { s.PublicationId = "dsi_other" }, signedtest.NodeKey()},
		"another Nebula key":                     {func(s *signv1.ServiceIdKey) { s.NebulaPubkey = bytes.Repeat([]byte{9}, 32) }, signedtest.NodeKey()},
		"another signing key":                    {func(s *signv1.ServiceIdKey) { s.SigningPubkey = make([]byte, 32) }, signedtest.NodeKey()},
		"a node key that is not in the manifest": {func(*signv1.ServiceIdKey) {}, signedtest.OtherKey()},
	} {
		st := proto.CloneOf(base)
		c.change(st)
		if _, err := Check(signedtest.Statement(st, c.key), cur, want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, raw := range [][]byte{nil, []byte("x")} {
		if _, err := Check(raw, cur, want); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	if _, err := Check(signedtest.Statement(base, signedtest.NodeKey()), cur, Want{Service: base.GetService()}); err == nil {
		t.Error("accepted without the own keys")
	}
}

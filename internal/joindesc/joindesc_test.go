package joindesc

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func TestBase45RFC9285(t *testing.T) {
	for in, want := range map[string]string{"AB": "BB8", "Hello!!": "%69 VD92EX0", "base-45": "UJCLQE7W581", "ietf!": "QED8WEX0"} {
		if got := base45Encode([]byte(in)); got != want {
			t.Errorf("encode %q = %q, want %q", in, got, want)
		}
		if got, err := base45Decode(want); err != nil || string(got) != in {
			t.Errorf("decode %q = %q, %v", want, got, err)
		}
	}
	for _, bad := range []string{"GGW", "A", "ab1", "::::"} {
		if _, err := base45Decode(bad); err == nil {
			t.Errorf("decode %q accepted", bad)
		}
	}
}

func FuzzBase45(f *testing.F) {
	f.Add([]byte("Hello!!"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := base45Decode(base45Encode(b))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("round trip of %x: %x, %v", b, got, err)
		}
	})
}

type network struct {
	node, root sign.Signer
	nodeID     string
	chain      *manifest.Chain
	fp         []byte
}

func newNetwork(t *testing.T, withRoot bool) *network {
	t.Helper()
	n := &network{nodeID: "nod_1"}
	n.node, _, _ = sign.GenerateEd25519()
	m := &signv1.Manifest{NetworkId: "net_1", Nodes: []*signv1.ManifestNode{{Id: n.nodeID, Role: signv1.ManifestNode_ROLE_VOTER,
		ApiPubkey: n.node.Public().Key}}}
	by := n.node
	if withRoot {
		n.root, _, _ = sign.GenerateEd25519()
		m.RootPubkey = n.root.Public().Key
		by = n.root
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, by)
	if err != nil {
		t.Fatal(err)
	}
	n.fp = manifest.Fingerprint(v1)
	if n.chain, err = manifest.New(v1, n.fp); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *network) descriptor(t *testing.T, edit func(*Params), nodeCert *signv1.Signed, by sign.Signer) *signv1.SignedDescriptor {
	t.Helper()
	p := Params{NetworkName: "home", Fingerprint: n.fp, Endpoints: []string{"https://192.0.2.1:4242"},
		Pins: [][]byte{bytes.Repeat([]byte{7}, 32)}, Token: "mgj_x", Expires: time.Now().Add(time.Hour), IssuerNodeID: n.nodeID}
	if edit != nil {
		edit(&p)
	}
	if by == nil {
		by = n.node
	}
	sd, err := Make(p, by, nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

func TestEncodings(t *testing.T) {
	n := newNetwork(t, false)
	sd := n.descriptor(t, nil, nil, nil)
	text, err := EncodeText(sd)
	if err != nil || !strings.HasPrefix(text, TextPrefix) {
		t.Fatal(text, err)
	}
	link, err := EncodeLink("join.example.org", sd)
	if err != nil || !strings.HasPrefix(link, "https://join.example.org/j#v1.") {
		t.Fatal(link, err)
	}
	for _, s := range []string{text, "\n  " + text + "\n", link} {
		got, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%.20q): %v", s, err)
		}
		if _, err := Verify(got, n.chain, time.Now()); err != nil {
			t.Errorf("Verify after Parse(%.20q): %v", s, err)
		}
	}
	for _, bad := range []string{"", "MGJ1:", "MGJ1:abc", "https://x/j#v1.!!", "hello", strings.Repeat("A", maxText+1)} {
		if _, err := Parse(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("Parse(%.20q) = %v", bad, err)
		}
	}
	t.Logf("MGJ1 text of a descriptor without root: %d characters", len(text))
}

func TestVerify(t *testing.T) {
	n := newNetwork(t, false)
	other := newNetwork(t, false)
	stranger, _, _ := sign.GenerateEd25519()
	now := time.Now()
	cases := map[string]struct {
		sd   *signv1.SignedDescriptor
		want error
	}{
		"other network":      {n.descriptor(t, func(p *Params) { p.Fingerprint = other.fp }, nil, nil), ErrInvalid},
		"unknown issuer":     {n.descriptor(t, func(p *Params) { p.IssuerNodeID = "nod_2" }, nil, nil), ErrInvalid},
		"signed by stranger": {n.descriptor(t, nil, nil, stranger), ErrInvalid},
		"expired":            {n.descriptor(t, func(p *Params) { p.Expires = now.Add(-time.Second) }, nil, nil), ErrExpired},
	}
	for name, c := range cases {
		if _, err := Verify(c.sd, n.chain, now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// A changed body breaks the signature.
	sd := n.descriptor(t, nil, nil, nil)
	sd.Body.Body = append(sd.Body.Body, 0x10, 0x01)
	if _, err := Verify(sd, n.chain, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("changed body: %v", err)
	}
}

func TestVerifyWithRoot(t *testing.T) {
	n := newNetwork(t, true)
	now := time.Now()
	nodePub := ed25519.PublicKey(n.node.Public().Key)
	nc, err := MakeNodeCert(n.root, n.nodeID, nodePub, n.fp, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(n.descriptor(t, nil, nc, nil), n.chain, now)
	if err != nil || !bytes.Equal(v.RootKey, n.root.Public().Key) {
		t.Fatalf("Verify = %v", err)
	}
	stranger, _, _ := sign.GenerateEd25519()
	bad := map[string]*signv1.Signed{"no node cert": nil}
	bad["node cert of a stranger"], _ = MakeNodeCert(stranger, n.nodeID, nodePub, n.fp, now.Add(time.Hour))
	bad["node cert for another node"], _ = MakeNodeCert(n.root, "nod_2", nodePub, n.fp, now.Add(time.Hour))
	bad["node cert for another key"], _ = MakeNodeCert(n.root, n.nodeID, ed25519.PublicKey(stranger.Public().Key), n.fp, now.Add(time.Hour))
	bad["expired node cert"], _ = MakeNodeCert(n.root, n.nodeID, nodePub, n.fp, now.Add(-time.Second))
	for name, c := range bad {
		if _, err := Verify(n.descriptor(t, nil, c, nil), n.chain, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestTokenOutsideSignature (F21 of the security review of 0.11.0): the node signs only the hash of the token; the
// value is outside the signature. A descriptor with another token value is invalid; a descriptor of an older
// release (the value in the signed body) still verifies.
func TestTokenOutsideSignature(t *testing.T) {
	n := newNetwork(t, false)
	now := time.Now()
	sd := n.descriptor(t, func(p *Params) { p.Token, p.TokenHash = "", TokenHash("mgj_secret") }, nil, nil)
	if d, _ := Peek(sd); d.GetToken() != "" || !bytes.Equal(d.GetTokenHash(), TokenHash("mgj_secret")) {
		t.Fatalf("signed body: %v", d)
	}
	if _, err := Verify(sd, n.chain, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("without the value: %v", err)
	}
	if _, err := Verify(WithToken(sd, "mgj_other"), n.chain, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("another value: %v", err)
	}
	v, err := Verify(WithToken(sd, "mgj_secret"), n.chain, now)
	if err != nil || v.Token != "mgj_secret" {
		t.Fatalf("with the value: %v %v", v, err)
	}
	// Make with the value: the signed body has only the hash.
	sd = n.descriptor(t, nil, nil, nil)
	if d, _ := Peek(sd); d.GetToken() != "" || sd.GetToken() != "mgj_x" {
		t.Errorf("Make with the value: %v, token %q", d, sd.GetToken())
	}
	// An older descriptor: the value in the signed body.
	old, err := sign.SignMessage(sign.PurposeDescriptor, &signv1.Descriptor{Version: 1, NetworkName: "home",
		NetworkFingerprint: n.fp, Token: "mgj_old", ExpiresMs: now.Add(time.Hour).UnixMilli(), IssuerNodeId: n.nodeID}, n.node)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(&signv1.SignedDescriptor{Body: old}, n.chain, now); err != nil || v.Token != "mgj_old" {
		t.Errorf("older descriptor: %v %v", v, err)
	}
	// The proof key is the same for the same value, and different for another.
	a, b := TokenProofKey("mgj_secret").Public().Key, TokenProofKey("mgj_secret").Public().Key
	if !bytes.Equal(a, b) || bytes.Equal(a, TokenProofKey("mgj_other").Public().Key) {
		t.Error("proof key")
	}
}

// FuzzParse (E-04, SR-2026-12-02): the text of a join comes from a QR code, a file or a link of another person. Parse
// must not panic or take much memory with any text; a descriptor that it reads gives the same descriptor again
// through its text.
func FuzzParse(f *testing.F) {
	sd := &signv1.SignedDescriptor{Body: &signv1.Signed{Body: []byte("descriptor"), Signatures: []*signv1.Signature{{
		KeyId: []byte("k"), Signature: []byte("s")}}}, Token: "t"}
	text, err := EncodeText(sd)
	if err != nil {
		f.Fatal(err)
	}
	link, err := EncodeLink("join.example.org", sd)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{text, link, " " + text + "\n", TextPrefix, TextPrefix + "%%%", "https://x" + linkPath + "!!",
		"MGN1:AAAA", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := Parse(s)
		if err != nil {
			return
		}
		again, err := EncodeText(got)
		if err != nil {
			return // a descriptor too large for the text: Parse of a link can read it
		}
		back, err := Parse(again)
		if err != nil || !proto.Equal(back, got) {
			t.Fatalf("the text of a parsed descriptor: %v, %v", back, err)
		}
	})
}

// TestInvitation (plan 40 §3.5): a token with an edge gives the join link at the root of the edge (the descriptor in
// the fragment, Parse reads it again), without a token the invitation link of the network, without an edge the MGJ1
// text.
func TestInvitation(t *testing.T) {
	body, _ := proto.Marshal(&signv1.Descriptor{Version: 1, NetworkName: "home"})
	withToken, _ := EncodeText(&signv1.SignedDescriptor{Body: &signv1.Signed{Body: body}, Token: "secret"})
	noToken, _ := EncodeText(&signv1.SignedDescriptor{Body: &signv1.Signed{Body: body}})
	link, err := Invitation(withToken, "https://join.example.org/n/home/")
	if err != nil || !strings.HasPrefix(link, "https://join.example.org/j#v1.") {
		t.Fatalf("the join link: %q %v", link, err)
	}
	if sd, err := Parse(link); err != nil || sd.GetToken() != "secret" {
		t.Errorf("the join link does not parse: %v %v", sd, err)
	}
	if s, err := Invitation(withToken, "https://example.org/magrathea/n/home"); err != nil || !strings.HasPrefix(s, "https://example.org/magrathea/j#v1.") {
		t.Errorf("the join link of an edge with a prefix: %q %v", s, err)
	}
	if s, err := Invitation(noToken, "https://example.org/magrathea/n/home"); err != nil || s != "https://example.org/magrathea/n/home/j" {
		t.Errorf("the invitation link: %q %v", s, err)
	}
	if s, err := Invitation(withToken, ""); err != nil || !strings.HasPrefix(s, TextPrefix) {
		t.Errorf("without an edge: %q %v", s, err)
	}
	if _, err := Invitation(noToken, "http://edge.example.org/n/home"); err == nil {
		t.Error("an edge without https accepted")
	}
}

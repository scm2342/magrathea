package rootsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func TestSignAndCheck(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	body, _ := proto.Marshal(&signv1.Manifest{Version: 3, NetworkId: "net_x", RootPubkey: pub,
		Nodes: []*signv1.ManifestNode{{Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, Endpoints: []string{"192.0.2.1:4242"}}}})
	msg := sign.Message(sign.PurposeManifest, body)
	req, err := NewRequest(pub, msg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	desc := strings.Join(Describe(r), "\n")
	if !strings.Contains(desc, "manifest version 3") || !strings.Contains(desc, "n1") {
		t.Errorf("describe:\n%s", desc)
	}
	if _, err := Sign(r, other); err == nil {
		t.Error("signed with another root")
	}
	sigText, err := Sign(r, priv)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := Check(req, sigText, pub)
	if err != nil || len(sigs) != 1 || !ed25519.Verify(pub, msg, sigs[0]) {
		t.Fatalf("check: %v", err)
	}
	// A signature for another request.
	req2, _ := NewRequest(pub, sign.Message(sign.PurposeBreakGlass, []byte("x")))
	if _, err := Check(req2, sigText, pub); err == nil {
		t.Error("a signature of another request is valid")
	}
	if k, err := ParsePublicKey(PublicKeyText(pub)); err != nil || !k.Equal(pub) {
		t.Errorf("public key text: %v", err)
	}
	if _, err := ParsePublicKey("garbage"); err == nil {
		t.Error("garbage is a public key")
	}
}

// signer answers the questions of Detached: it signs the newest request file in dir and gives the path of the
// signature file.
type signer struct {
	dir  string
	priv ed25519.PrivateKey
	t    *testing.T
	buf  []byte
}

func (s *signer) Read(p []byte) (int, error) {
	if len(s.buf) == 0 {
		files, _ := filepath.Glob(filepath.Join(s.dir, "root-request-*.mgroot"))
		last := files[len(files)-1]
		text, _ := os.ReadFile(last)
		r, err := ParseRequest(string(text))
		if err != nil {
			s.t.Fatal(err)
		}
		sigText, err := Sign(r, s.priv)
		if err != nil {
			s.t.Fatal(err)
		}
		out := last + ".sig"
		if err := os.WriteFile(out, []byte(sigText), 0o600); err != nil {
			s.t.Fatal(err)
		}
		s.buf = []byte(out + "\n")
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// TestDetached: the detached signer makes the same signatures as the key, for two messages in a row (server init:
// the manifest and the node certificate).
func TestDetached(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	var out strings.Builder
	d := &Detached{Pub: pub, Dir: dir, In: &signer{dir: dir, priv: priv, t: t}, Out: &out}
	for _, body := range []string{"first", "second"} {
		s, err := sign.Sign(sign.PurposeNodeCert, []byte(body), d)
		if err != nil {
			t.Fatal(err)
		}
		if err := sign.VerifyAll(sign.PurposeNodeCert, s, d.Public()); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(out.String(), "magrathea root sign") {
		t.Errorf("no instructions: %q", out.String())
	}
	// Two bodies in one request (server init: the manifest and the node certificate).
	files, _ := filepath.Glob(filepath.Join(dir, "*.mgroot"))
	signed, err := sign.SignBodies(d, []sign.Purpose{sign.PurposeManifest, sign.PurposeNodeCert}, [][]byte{[]byte("m"), []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := filepath.Glob(filepath.Join(dir, "*.mgroot"))
	if len(after) != len(files)+1 {
		t.Errorf("%d requests for two bodies", len(after)-len(files))
	}
	if sign.VerifyAll(sign.PurposeManifest, signed[0], d.Public()) != nil || sign.VerifyAll(sign.PurposeNodeCert, signed[1], d.Public()) != nil {
		t.Error("the batch signatures do not verify")
	}
	text, _ := os.ReadFile(after[len(after)-1])
	r, _ := ParseRequest(string(text))
	if desc := strings.Join(Describe(r), "\n"); !strings.Contains(desc, "Item 2 of 2") {
		t.Errorf("describe:\n%s", desc)
	}
}

// TestDetachedAsksAgain (a bug of release 0.16: the init stopped at an unreadable signature file, and a new run
// needs a new signature): a path that does not exist, a file that the process can not read, and a wrong signature
// each give the reason and the prompt again; then the right file. The end of the input stops it.
func TestDetachedAsksAgain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wrong.sig"), []byte("not a signature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	in := io.MultiReader(strings.NewReader(filepath.Join(dir, "missing.sig")+"\n"+filepath.Join(dir, "wrong.sig")+"\n"),
		&signer{dir: dir, priv: priv, t: t})
	d := &Detached{Pub: pub, Dir: dir, In: in, Out: &out}
	s, err := sign.Sign(sign.PurposeNodeCert, []byte("body"), d)
	if err != nil {
		t.Fatalf("after two wrong answers: %v\n%s", err, out.String())
	}
	if err := sign.VerifyAll(sign.PurposeNodeCert, s, d.Public()); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "The path of the signature file: "); n != 3 {
		t.Errorf("%d prompts, want 3:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "missing.sig") {
		t.Errorf("no reason for the missing file:\n%s", out.String())
	}
	// The end of the input: an error, no endless loop.
	d = &Detached{Pub: pub, Dir: dir, In: strings.NewReader(filepath.Join(dir, "missing.sig") + "\n"), Out: &out}
	if _, err := sign.Sign(sign.PurposeNodeCert, []byte("body"), d); err == nil {
		t.Error("no error at the end of the input")
	}
}

// FuzzParseRequest (E-04, SR-2026-12-02): the owner pastes the request text into the tool of the offline root.
// ParseRequest must not panic with any text, and a request that it accepts has 1 to 16 items with a purpose.
func FuzzParseRequest(f *testing.F) {
	pub, _, _ := ed25519.GenerateKey(nil)
	req, err := NewRequest(pub, sign.Message(sign.PurposeBreakGlass, []byte("x")))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(req)
	f.Add(requestPrefix)
	f.Add(requestPrefix + "AAAA")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRequest(s)
		if err != nil {
			return
		}
		if len(r.GetItems()) == 0 || len(r.GetItems()) > 16 {
			t.Fatalf("accepted with %d items", len(r.GetItems()))
		}
		for _, it := range r.GetItems() {
			if it.GetPurpose() == "" {
				t.Fatal("accepted an item without a purpose")
			}
		}
		_ = Describe(r) // the tool shows each accepted request
	})
}

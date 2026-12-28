package agent

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
	"google.golang.org/protobuf/proto"
)

// TestIdentityChain (plan 71 §6): the agent writes the verified manifest chain to a file that each user can read; a
// verifier accepts it. A new manifest replaces the file, and "Forget network" deletes it. Without the folder, no file.
func TestIdentityChain(t *testing.T) {
	h := newSignedHost(t)
	a := h.a
	if err := a.writeIdentityChain(); err != nil || a.identityChainPath() != "" {
		t.Errorf("without a folder: %v", err)
	}
	a.opt.IdentityDir = filepath.Join(t.TempDir(), "identity")
	if err := os.MkdirAll(a.opt.IdentityDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(a.path("trust", "manifests"), 0o750); err != nil {
		t.Fatal(err)
	}
	v1, _ := proto.Marshal(signedtest.Manifest())
	if err := os.WriteFile(a.path("trust", "manifests", "1.pb"), v1, 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(version int) {
		t.Helper()
		if err := a.writeIdentityChain(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(a.identityChainPath())
		if err != nil {
			t.Fatal(err)
		}
		if ms, err := signed.ParseChain(b); err != nil || len(ms) != version {
			t.Errorf("the chain: %d manifests, %v", len(ms), err)
		}
		p := signedtest.Policy()
		p.Chain = b
		if _, err := signed.New(p); err != nil {
			t.Errorf("the verifier: %v", err)
		}
		for path, want := range map[string]os.FileMode{a.opt.IdentityDir: 0o755, a.identityChainPath(): 0o644} {
			if runtime.GOOS == "windows" { // no Unix modes (and no services of a device)
				break
			}
			if st, err := os.Stat(path); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v", path, st.Mode(), err)
			}
		}
	}
	check(1)
	m2 := proto.CloneOf(a.chain.Current())
	m2.Nodes[0].ApiPubkey = signedtest.OtherKey().Public().(ed25519.PublicKey)
	body, err := a.chain.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.NodeKey()),
		sign.NewEd25519Signer(signedtest.OtherKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.addManifests([]*signv1.Signed{v2}); err != nil {
		t.Fatal(err)
	}
	check(2)
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(a.identityChainPath(), old, old)
	check(2)
	if st, _ := os.Stat(a.identityChainPath()); !st.ModTime().Equal(old.Truncate(time.Nanosecond)) && time.Since(st.ModTime()) < time.Minute {
		t.Error("the file is written again without a new manifest")
	}
	if err := a.removeNetworkFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.identityChainPath()); !os.IsNotExist(err) {
		t.Errorf("the chain after a forget: %v", err)
	}
}

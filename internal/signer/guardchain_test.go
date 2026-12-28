package signer

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func chainGuard(t *testing.T) (*guard, string, []*signv1.Signed) {
	t.Helper()
	s, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ch, fp := chain(t, true, voter{"nod_1", s})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)), 0o600); err != nil {
		t.Fatal(err)
	}
	return newGuard(dir, nil), dir, ch
}

func writeProto(t *testing.T, path string, m proto.Message) {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// forged is a manifest with a good format that nobody signed: version v, without the requirement.
func forged(t *testing.T, from *signv1.Signed, v uint64) *signv1.Signed {
	t.Helper()
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(from.GetBody(), m); err != nil {
		t.Fatal(err)
	}
	m.Version, m.EntitlementsRequired = v, false
	body, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return &signv1.Signed{Body: body, Signatures: from.GetSignatures()}
}

func guardReq(ch []*signv1.Signed) *signerv1.IssueRequest {
	return &signerv1.IssueRequest{Name: "x", Kind: "operational", SubjectId: "dev_1", PublicKey: make([]byte, 32), Manifests: ch}
}

// TestS595KeptChain (S-595): the signer keeps the chain and verifies it from the pin at each read: a kept manifest with
// a good format and without the signatures of the voters is a refusal, not the newest manifest.
func TestS595KeptChain(t *testing.T) {
	g, dir, ch := chainGuard(t)
	if err := g.check(guardReq(ch)); !errors.Is(err, errNoEntitlement) {
		t.Fatalf("a good chain: %v", err)
	}
	if err := newGuard(dir, nil).check(guardReq(nil)); !errors.Is(err, errNoEntitlement) {
		t.Fatalf("the kept chain after a restart: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, requiredFile)); err != nil { // else the mark refuses
		t.Fatal(err)
	}
	writeProto(t, filepath.Join(dir, chainFile), &signv1.ManifestChain{Manifests: []*signv1.Signed{ch[0], forged(t, ch[1], 2)}})
	for name, g := range map[string]*guard{"the running signer": g, "after a restart": newGuard(dir, nil)} {
		if err := g.check(guardReq(nil)); !errors.Is(err, errGuard) {
			t.Errorf("%s: a kept chain with a wrong signature: %v, want a refusal", name, err)
		}
		if !strings.Contains(g.status(), chainFile) {
			t.Errorf("%s: the status %q does not name the file", name, g.status())
		}
	}
}

// TestS595OldFile (S-595): the kept manifest of an older release has no chain: it is only a lower limit of the version
// until the first verified chain; then it goes away. The next manifest of a chain that is one version behind is used.
func TestS595OldFile(t *testing.T) {
	old := func(t *testing.T, s *signv1.Signed) (*guard, string, []*signv1.Signed) {
		g, dir, ch := chainGuard(t)
		if s == nil {
			s = ch[1]
		}
		writeProto(t, filepath.Join(dir, manifestFile), s)
		return g, dir, ch
	}
	gone := func(t *testing.T, dir string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(dir, manifestFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the old file is still there (%v)", err)
		}
	}
	t.Run("no chain", func(t *testing.T) {
		g, _, _ := old(t, nil)
		if err := g.check(guardReq(nil)); !errors.Is(err, errGuard) {
			t.Errorf("an old file alone: %v, want a refusal", err)
		}
		if st := g.status(); st != "" {
			t.Errorf("the status %q: the next request brings the chain", st)
		}
	})
	t.Run("the same version", func(t *testing.T) {
		g, dir, ch := old(t, nil)
		if err := g.check(guardReq(ch)); !errors.Is(err, errNoEntitlement) {
			t.Errorf("%v", err)
		}
		gone(t, dir)
	})
	t.Run("one version behind", func(t *testing.T) {
		g, dir, ch := old(t, nil)
		if err := g.check(guardReq(ch[:1])); !errors.Is(err, errNoEntitlement) { // version 2 requires them
			t.Errorf("%v", err)
		}
		gone(t, dir)
	})
	t.Run("a newer version that does not verify", func(t *testing.T) {
		_, _, other := chainGuard(t)
		g, dir, ch := old(t, forged(t, other[1], 9))
		if err := g.check(guardReq(ch)); !errors.Is(err, errGuard) {
			t.Errorf("a chain older than the lower limit: %v, want a refusal", err)
		}
		if _, err := os.Stat(filepath.Join(dir, manifestFile)); err != nil {
			t.Errorf("the lower limit went away: %v", err)
		}
	})
}

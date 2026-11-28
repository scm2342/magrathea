package manifest

import (
	"crypto/sha256"
	"errors"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

type node struct {
	id string
	s  sign.Signer
}

func newNode(t *testing.T, id string) node {
	t.Helper()
	s, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return node{id, s}
}

func manifestOf(root sign.Signer, voters ...node) *signv1.Manifest {
	m := &signv1.Manifest{NetworkId: "net_1"}
	if root != nil {
		m.RootPubkey = root.Public().Key
	}
	for _, v := range voters {
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: v.id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: v.s.Public().Key, CaCertificate: []byte(v.id + "\n")})
	}
	return m
}

func signers(ns ...node) []sign.Signer {
	var out []sign.Signer
	for _, n := range ns {
		out = append(out, n.s)
	}
	return out
}

func start(t *testing.T, root sign.Signer, voters ...node) (*Chain, []byte) {
	t.Helper()
	body, err := First(manifestOf(root, voters...))
	if err != nil {
		t.Fatal(err)
	}
	var ss []sign.Signer
	if root != nil {
		ss = []sign.Signer{root}
	} else {
		ss = signers(voters...)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(v1)
	c, err := New(v1, fp)
	if err != nil {
		t.Fatal(err)
	}
	return c, fp
}

func next(t *testing.T, c *Chain, m *signv1.Manifest, by ...sign.Signer) *signv1.Signed {
	t.Helper()
	body, err := c.Next(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, body, by...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFingerprintAnchor(t *testing.T) {
	a := newNode(t, "node_a")
	c, fp := start(t, nil, a)
	if _, err := New(c.Signed(0)[0], append([]byte{}, fp[:31]...)); !errors.Is(err, ErrFingerprint) {
		t.Fatalf("wrong fingerprint accepted: %v", err)
	}
	other, _ := start(t, nil, a)
	if _, err := New(other.Signed(0)[0], fp); !errors.Is(err, ErrFingerprint) && err != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestSingleVoterChain(t *testing.T) {
	a := newNode(t, "node_a")
	c, _ := start(t, nil, a)
	if err := c.Append(next(t, c, manifestOf(nil, a), a.s)); err != nil {
		t.Fatalf("append v2: %v", err)
	}
	if c.Current().GetVersion() != 2 || string(c.CABundlePEM()) != "node_a\n" {
		t.Fatalf("current = %v", c.Current())
	}
}

func TestStrangerCannotSign(t *testing.T) {
	a, x := newNode(t, "node_a"), newNode(t, "node_x")
	c, _ := start(t, nil, a)
	// A compromised or foreign node tries to add itself (ADR-0027).
	if err := c.Append(next(t, c, manifestOf(nil, a, x), x.s)); !errors.Is(err, sign.ErrMissingSignatures) {
		t.Fatalf("manifest of a stranger accepted: %v", err)
	}
}

func TestMajorityOfPreviousVoters(t *testing.T) {
	a, b, cc := newNode(t, "node_a"), newNode(t, "node_b"), newNode(t, "node_c")
	c, _ := start(t, nil, a, b, cc)
	// One compromised voter cannot change the manifest.
	if err := c.Append(next(t, c, manifestOf(nil, a), a.s)); !errors.Is(err, sign.ErrMissingSignatures) {
		t.Fatalf("1 of 3 accepted: %v", err)
	}
	// Remove node_c: majority (2 of 3) of the previous voters signs.
	if err := c.Append(next(t, c, manifestOf(nil, a, b), a.s, b.s)); err != nil {
		t.Fatalf("2 of 3: %v", err)
	}
	// Now the voters are a and b. c is not a voter any more: a + c is only 1 of 2, not a majority.
	if err := c.Append(next(t, c, manifestOf(nil, a, b, cc), cc.s, a.s)); !errors.Is(err, sign.ErrMissingSignatures) {
		t.Fatalf("removed voter counted: %v", err)
	}
}

func TestSequenceRules(t *testing.T) {
	a := newNode(t, "node_a")
	c, _ := start(t, nil, a)
	prev := sha256.Sum256(c.Signed(0)[0].GetBody())
	raw := func(version uint64, prevHash []byte) *signv1.Signed {
		m := manifestOf(nil, a)
		m.Version, m.PrevHash = version, prevHash
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := sign.Sign(sign.PurposeManifest, b, a.s)
		return s
	}
	if err := c.Append(raw(3, prev[:])); !errors.Is(err, ErrSequence) {
		t.Errorf("skipped version accepted: %v", err)
	}
	if err := c.Append(raw(2, make([]byte, 32))); !errors.Is(err, ErrSequence) {
		t.Errorf("wrong prev_hash accepted: %v", err)
	}
	// A replay of version 1 is not the next version (rollback, ADR-0027).
	if err := c.Append(c.Signed(0)[0]); !errors.Is(err, ErrSequence) {
		t.Errorf("old manifest accepted: %v", err)
	}
	if err := c.Append(raw(2, prev[:])); err != nil {
		t.Errorf("correct next version: %v", err)
	}
}

func TestRootTakesOver(t *testing.T) {
	a, b, cc := newNode(t, "node_a"), newNode(t, "node_b"), newNode(t, "node_c")
	root, _, _ := sign.GenerateEd25519()
	c, _ := start(t, nil, a, b, cc)
	// The voter majority adds a root; the new root signs too (proof of possession, ADR-0044).
	if err := c.Append(next(t, c, manifestOf(root, a, b, cc), a.s, b.s)); err == nil {
		t.Fatal("a new root without its signature")
	}
	if err := c.Append(next(t, c, manifestOf(root, a, b, cc), a.s, b.s, root)); err != nil {
		t.Fatalf("add root: %v", err)
	}
	// From now on, the voters alone cannot sign.
	if err := c.Append(next(t, c, manifestOf(root, a, b), a.s, b.s, cc.s)); !errors.Is(err, sign.ErrMissingSignatures) {
		t.Fatalf("voters accepted after root: %v", err)
	}
	if err := c.Append(next(t, c, manifestOf(root, a, b), root)); err != nil {
		t.Fatalf("root signs: %v", err)
	}
	// Only the root can remove the root.
	if err := c.Append(next(t, c, manifestOf(nil, a, b), a.s, b.s)); !errors.Is(err, sign.ErrMissingSignatures) {
		t.Fatalf("voters removed the root: %v", err)
	}
	if err := c.Append(next(t, c, manifestOf(nil, a, b), root)); err != nil {
		t.Fatalf("root removes itself: %v", err)
	}
}

// TestRootRotation (ADR-0044, F10): a new root is valid when the old root and the new root sign the manifest.
func TestRootRotation(t *testing.T) {
	a := newNode(t, "node_a")
	old, _, _ := sign.GenerateEd25519()
	nw, _, _ := sign.GenerateEd25519()
	c, _ := start(t, old, a)
	for name, by := range map[string][]sign.Signer{"the old root only": {old}, "the new root only": {nw},
		"the voter and the new root": {a.s, nw}} {
		if err := c.Append(next(t, c, manifestOf(nw, a), by...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := c.Append(next(t, c, manifestOf(nw, a), old, nw)); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	// Then only the new root.
	if err := c.Append(next(t, c, manifestOf(nw, a), old)); err == nil {
		t.Error("the old root after the rotation")
	}
	if err := c.Append(next(t, c, manifestOf(nw, a), nw)); err != nil {
		t.Errorf("the new root: %v", err)
	}
}

func TestNetworkIDAndValidation(t *testing.T) {
	a := newNode(t, "node_a")
	c, _ := start(t, nil, a)
	m := manifestOf(nil, a)
	m.NetworkId = "net_other"
	if err := c.Append(next(t, c, m, a.s)); !errors.Is(err, ErrInvalid) {
		t.Errorf("network change accepted: %v", err)
	}
	m = manifestOf(nil, a)
	m.Nodes = append(m.Nodes, m.Nodes[0])
	if err := c.Append(next(t, c, m, a.s)); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate node accepted: %v", err)
	}
	m = manifestOf(nil, a)
	m.Nodes[0].Role = signv1.ManifestNode_ROLE_NONVOTER
	if err := c.Append(next(t, c, m, a.s)); !errors.Is(err, ErrInvalid) {
		t.Errorf("manifest without voters accepted: %v", err)
	}
}

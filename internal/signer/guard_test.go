package signer

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

type voter struct {
	id string
	s  sign.Signer
}

// chain makes a manifest chain of the voters: version 1 without the requirement, version 2 with it (required).
func chain(t *testing.T, required bool, vs ...voter) ([]*signv1.Signed, []byte) {
	t.Helper()
	m := &signv1.Manifest{NetworkId: "net_1"}
	var ss []sign.Signer
	for _, v := range vs {
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: v.id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: v.s.Public().Key,
			CaCertificate: []byte(v.id + "\n")})
		ss = append(ss, v.s)
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	fp := manifest.Fingerprint(v1)
	c, err := manifest.New(v1, fp)
	if err != nil {
		t.Fatal(err)
	}
	if !required {
		return []*signv1.Signed{v1}, fp
	}
	m2 := proto.Clone(c.Current()).(*signv1.Manifest)
	m2.EntitlementsRequired = true
	body, err = c.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	return []*signv1.Signed{v1, v2}, fp
}

// TestGuard (release 0.18, ADR-0052): without a fingerprint or without the requirement, all passes; with it, a
// majority of the voters on the same content before the end; another content, an expired or a foreign signature
// does not count; an older chain does not take the requirement back.
func TestGuard(t *testing.T) {
	var vs []voter
	for _, id := range []string{"nod_1", "nod_2", "nod_3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, voter{id, s})
	}
	dir := t.TempDir()
	g := newGuard(dir, nil)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	pub := make([]byte, 32)
	req := func() *signerv1.IssueRequest {
		return &signerv1.IssueRequest{Name: "laptop.alice.home.internal", Networks: []string{"10.87.0.16/16", "fd00::10/64"},
			Groups: []string{"u:alice", "mg:member"}, PublicKey: pub, Kind: "operational", SubjectId: "dev_1"}
	}
	content := &raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "dev_1", Name: "laptop.alice.home.internal",
		Networks: []string{"fd00::10/64", "10.87.0.16/16"}, Groups: []string{"mg:member", "u:alice"}, NebulaPubkey: pub,
		Operational: true}
	signed := func(v voter, edit func(*raftv1.Entitlement)) *signv1.Signed {
		e := proto.Clone(content).(*raftv1.Entitlement)
		e.VoterId, e.TimeMs, e.ValidUntilMs = v.id, now.UnixMilli(), now.Add(time.Hour).UnixMilli()
		if edit != nil {
			edit(e)
		}
		s, err := sign.SignMessage(sign.PurposeEntitlement, e, v.s)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	plain, fp := chain(t, false, vs...)
	r := req()
	r.Manifests = plain
	if err := g.check(r); err != nil {
		t.Fatalf("without a fingerprint: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := g.check(r); err != nil {
		t.Fatalf("without the requirement: %v", err)
	}
	required, fp2 := chain(t, true, vs...)
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp2)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Manifests = required
	if err := g.check(r); !errors.Is(err, errNoEntitlement) {
		t.Fatalf("required, without entitlements: %v", err)
	}
	other, _, _ := sign.GenerateEd25519()
	for name, c := range map[string]struct {
		sigs []*signv1.Signed
		ok   bool
	}{
		"a majority":         {[]*signv1.Signed{signed(vs[0], nil), signed(vs[1], nil)}, true},
		"one of three":       {[]*signv1.Signed{signed(vs[0], nil)}, false},
		"the same voter two": {[]*signv1.Signed{signed(vs[0], nil), signed(vs[0], nil)}, false},
		"another content": {[]*signv1.Signed{signed(vs[0], nil), signed(vs[1], func(e *raftv1.Entitlement) {
			e.Groups = append(e.Groups, "admins")
		})}, false},
		"expired": {[]*signv1.Signed{signed(vs[0], nil), signed(vs[1], func(e *raftv1.Entitlement) {
			e.ValidUntilMs = now.UnixMilli()
		})}, false},
		"a foreign key": {[]*signv1.Signed{signed(vs[0], nil), signed(voter{"nod_2", other}, nil)}, false},
	} {
		r := req()
		r.Entitlements = c.sigs // without a chain: the kept manifest (required) applies
		if err := g.check(r); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The bootstrap certificate: the device ID, only mg:bootstrap.
	b := req()
	b.Kind, b.Name, b.Groups = "bootstrap", "dev_1", []string{"mg:bootstrap"}
	b.Entitlements = []*signv1.Signed{signed(vs[0], nil), signed(vs[2], nil)}
	if err := g.check(b); err != nil {
		t.Errorf("bootstrap: %v", err)
	}
	b.Groups = []string{"mg:bootstrap", "admins"}
	if err := g.check(b); err == nil {
		t.Error("a bootstrap certificate with more groups")
	}
	// An older chain (version 1, without the requirement) does not take the requirement back.
	r = req()
	r.Manifests = required[:1]
	if err := g.check(r); !errors.Is(err, errNoEntitlement) {
		t.Errorf("an older chain: %v", err)
	}
}

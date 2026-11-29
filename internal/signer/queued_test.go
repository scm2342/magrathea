package signer

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestGuardQueued (release 0.18, plan 30 step 3): a device of the local queue gets its certificates with a majority
// on its token and on the lease of this node, the token proof over its EnrollBody, an address of the lease, and the
// name and groups of the token; else the signer refuses.
func TestGuardQueued(t *testing.T) {
	var vs []voter
	for _, id := range []string{"nod_1", "nod_2", "nod_3"} {
		s, _, _ := sign.GenerateEd25519()
		vs = append(vs, voter{id, s})
	}
	dir := t.TempDir()
	required, fp := chain(t, true, vs...)
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)), 0o644); err != nil {
		t.Fatal(err)
	}
	g := newGuard(dir, func() []byte { return vs[0].s.Public().Key }) // this signer is the one of nod_1
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	proofKey, _, _ := sign.GenerateEd25519()
	hash := []byte("0123456789abcdef0123456789abcdef")
	pub := make([]byte, 32)
	pub[0] = 5
	signAll := func(e *raftv1.Entitlement, by ...voter) []*signv1.Signed {
		var out []*signv1.Signed
		for _, v := range by {
			c := proto.Clone(e).(*raftv1.Entitlement)
			c.VoterId, c.TimeMs, c.ValidUntilMs = v.id, now.UnixMilli(), now.Add(time.Hour).UnixMilli()
			s, err := sign.SignMessage(sign.PurposeEntitlement, c, v.s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	token := &raftv1.Entitlement{Version: 1, Kind: "token", NetworkId: "net_1", SubjectId: "tok_1", TokenHash: hash,
		ProofPubkey: proofKey.Public().Key, ApprovalMode: "auto", ExpiresMs: now.Add(time.Hour).UnixMilli(), Zone: "home.internal",
		Groups: []string{"kiosks", "mg:member"}}
	lease := &raftv1.Entitlement{Version: 1, Kind: "lease", NetworkId: "net_1", SubjectId: "lease:nod_1", Hosts: []uint32{200, 201},
		Cidr4: "10.87.0.0/16", Cidr6: "fd00::/64"}
	body, _ := proto.Marshal(&apiv1.EnrollBody{Version: 1, NetworkFingerprint: fp, TokenHash: hash, DeviceName: "kiosk-1",
		NebulaPubkey: pub, TimeMs: now.UnixMilli()})
	proofSig, _ := sign.Sign(sign.PurposeEnrollToken, body, proofKey)
	queued := &raftv1.EnrollDevice{DeviceId: "dev_9", TokenHash: hash, EnrollBody: body, TokenProof: proofSig.GetSignatures()}
	req := func(edit func(*signerv1.IssueRequest)) *signerv1.IssueRequest {
		r := &signerv1.IssueRequest{Kind: "operational", SubjectId: "dev_9", Name: "kiosk-1.home.internal",
			Networks: []string{"10.87.0.200/16", "fd00::c8/64"}, Groups: []string{"mg:member", "kiosks"}, PublicKey: pub,
			Manifests: required, Queued: queued, TokenEntitlements: signAll(token, vs[0], vs[1]),
			LeaseEntitlements: signAll(lease, vs[1], vs[2])}
		if edit != nil {
			edit(r)
		}
		return r
	}
	if err := g.check(req(nil)); err != nil {
		t.Fatalf("the operational certificate: %v", err)
	}
	if err := g.check(req(func(r *signerv1.IssueRequest) {
		r.Kind, r.Name, r.Groups = "bootstrap", "dev_9", []string{"mg:bootstrap"}
	})); err != nil {
		t.Errorf("the bootstrap certificate: %v", err)
	}
	other, _, _ := sign.GenerateEd25519()
	foreignSig, _ := sign.Sign(sign.PurposeEnrollToken, body, other)
	expired := proto.Clone(token).(*raftv1.Entitlement)
	expired.ExpiresMs = now.Add(-time.Minute).UnixMilli()
	otherLease := proto.Clone(lease).(*raftv1.Entitlement)
	otherLease.SubjectId = "lease:nod_2"
	for name, edit := range map[string]func(*signerv1.IssueRequest){
		"one voter on the token":    func(r *signerv1.IssueRequest) { r.TokenEntitlements = r.TokenEntitlements[:1] },
		"the lease of another node": func(r *signerv1.IssueRequest) { r.LeaseEntitlements = signAll(otherLease, vs[1], vs[2]) },
		"an address outside the lease": func(r *signerv1.IssueRequest) {
			r.Networks = []string{"10.87.0.50/16", "fd00::32/64"}
		},
		"more groups":        func(r *signerv1.IssueRequest) { r.Groups = append(r.Groups, "admins") },
		"another Nebula key": func(r *signerv1.IssueRequest) { r.PublicKey = make([]byte, 32) },
		"another name":       func(r *signerv1.IssueRequest) { r.Name = "router.home.internal" },
		"an expired token":   func(r *signerv1.IssueRequest) { r.TokenEntitlements = signAll(expired, vs[0], vs[1]) },
		"a foreign token proof": func(r *signerv1.IssueRequest) {
			r.Queued = proto.Clone(queued).(*raftv1.EnrollDevice)
			r.Queued.TokenProof = foreignSig.GetSignatures()
		},
		"another device": func(r *signerv1.IssueRequest) { r.SubjectId = "dev_8" },
	} {
		if err := g.check(req(edit)); !errors.Is(err, errNoEntitlement) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

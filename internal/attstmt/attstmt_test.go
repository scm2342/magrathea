package attstmt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

type voters struct {
	signers []sign.Signer
	nv      sign.Signer
	m       *signv1.Manifest
}

func newVoters(t *testing.T) *voters {
	t.Helper()
	v := &voters{m: &signv1.Manifest{Version: 5}}
	for i := range 3 {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		v.signers = append(v.signers, s)
		v.m.Nodes = append(v.m.Nodes, &signv1.ManifestNode{Id: string(rune('a' + i)), Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: s.Public().Key})
	}
	v.nv, _, _ = sign.GenerateEd25519()
	v.m.Nodes = append(v.m.Nodes, &signv1.ManifestNode{Id: "nv", Role: signv1.ManifestNode_ROLE_NONVOTER,
		ApiPubkey: v.nv.Public().Key})
	return v
}

var (
	h1 = bytes.Repeat([]byte{1}, 32)
	h2 = bytes.Repeat([]byte{2}, 32)
	h3 = bytes.Repeat([]byte{3}, 32)
)

// TestStatement (plan 60 §3.4): a statement needs more than half of the voters, the set of their state, the network,
// the manifest version and an age of at most MaxAge; the set of the node must be the set of the statement.
func TestStatement(t *testing.T) {
	v := newVoters(t)
	fp := []byte("fingerprint of the network")
	set := SetHash([][]byte{h2, h1})
	if !bytes.Equal(set, SetHash([][]byte{h1, h2})) {
		t.Fatal("the set hash depends on the order")
	}
	forged := SetHash([][]byte{h1, h3})
	now := time.Date(2026, 12, 19, 20, 17, 0, 0, time.UTC)
	hour := Hour(now)
	body, err := Body(fp, 5, set, hour)
	if err != nil {
		t.Fatal(err)
	}
	if Answer(v.signers[0], fp, 5, forged, now, body) != nil || Answer(v.signers[0], fp, 5, nil, now, body) != nil {
		t.Error("a voter signs a set that is not the set of its state")
	}
	if Answer(v.signers[0], fp, 6, set, now, body) != nil || Answer(v.signers[0], []byte("other"), 5, set, now, body) != nil {
		t.Error("a voter signs for another manifest version or network")
	}
	if Answer(v.signers[0], fp, 5, set, now.Add(3*time.Hour), body) != nil ||
		Answer(v.signers[0], fp, 5, set, now.Add(-time.Hour), body) != nil {
		t.Error("a voter signs an old hour or an hour that did not start")
	}
	one := Answer(v.signers[0], fp, 5, set, now, body)
	two := Answer(v.signers[1], fp, 5, set, now, body)
	if one == nil || two == nil {
		t.Fatal("a voter does not sign a valid statement")
	}
	if err := Verify(freshness.Merge(one, Answer(v.nv, fp, 5, set, now, body)), [][]byte{h1, h2}, fp, v.m, now); err == nil {
		t.Error("one voter and a non-voter are valid")
	}
	both := freshness.Merge(one, two)
	if err := Verify(both, [][]byte{h2, h1}, fp, v.m, now); err != nil {
		t.Fatalf("valid statement: %v", err)
	}
	// A node gives another set with the valid statement: refused.
	if err := Verify(both, [][]byte{h1, h3}, fp, v.m, now); err == nil {
		t.Error("another set with a valid statement")
	}
	if err := Verify(both, [][]byte{h1}, fp, v.m, now); err == nil {
		t.Error("a part of the set with a valid statement")
	}
	// The signatures of the credential key are not valid here (the purpose).
	c1, _ := sign.Sign(sign.PurposeCredentialKey, body, v.signers[0])
	c2, _ := sign.Sign(sign.PurposeCredentialKey, body, v.signers[1])
	if err := Verify(freshness.Merge(c1, c2), [][]byte{h1, h2}, fp, v.m, now); err == nil {
		t.Error("signatures of another purpose are valid")
	}
	if err := Verify(both, [][]byte{h1, h2}, fp, &signv1.Manifest{Version: 6, Nodes: v.m.Nodes}, now); !errors.Is(err, ErrOtherVersion) {
		t.Errorf("another manifest version: %v", err)
	}
	if err := Verify(both, [][]byte{h1, h2}, []byte("other"), v.m, now); err == nil {
		t.Error("valid for another network")
	}
	if err := Verify(both, [][]byte{h1, h2}, fp, v.m, now.Add(MaxAge+time.Hour)); err == nil {
		t.Error("a stale statement is valid")
	}
	if err := Verify(both, [][]byte{h1, h2}, fp, v.m, time.UnixMilli(hour).Add(-time.Hour)); err == nil {
		t.Error("a statement of 1 hour in the future is valid")
	}
	if err := Verify(nil, nil, fp, v.m, now); !errors.Is(err, ErrNoStatement) {
		t.Errorf("no statement: %v", err)
	}
	if !Contains([][]byte{h1, h2}, h2) || Contains([][]byte{h1, h2}, h3) {
		t.Error("Contains")
	}
}

// TestKeeper: the keeper makes a statement with the other voters, none without attachments, and a new one after a
// change of the set; a voter with a bad signature does not stop it.
func TestKeeper(t *testing.T) {
	v := newVoters(t)
	fp := []byte("fp")
	now := time.Date(2026, 12, 19, 20, 17, 0, 0, time.UTC)
	var state [][]byte
	byID := map[string]sign.Signer{"a": v.signers[0], "b": v.signers[1], "c": v.signers[2]}
	k := &Keeper{Signer: v.signers[0], Fingerprint: fp, NodeID: "a", Manifest: func() *signv1.Manifest { return v.m },
		Hashes: func(context.Context) ([][]byte, error) { return append([][]byte(nil), state...), nil },
		Ask: func(_ context.Context, id string, body []byte) ([]byte, error) {
			var set []byte
			if len(state) > 0 {
				set = SetHash(state)
			}
			s := Answer(byID[id], fp, 5, set, now, body)
			if s != nil && id == "c" { // a compromised voter: a bad signature
				s.Signatures[0].Signature = make([]byte, len(s.Signatures[0].Signature))
			}
			if s == nil {
				return nil, nil
			}
			return proto.Marshal(s)
		},
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if !k.Round(ctx) {
		t.Fatal("no attachments: not done")
	}
	if st, _ := k.Get(); st != nil {
		t.Fatal("a statement without attachments")
	}
	state = [][]byte{h2, h1}
	if !k.Round(ctx) {
		t.Fatal("no statement")
	}
	st, hashes := k.Get()
	if err := Verify(st, hashes, fp, v.m, now); err != nil || !bytes.Equal(hashes[0], h1) {
		t.Fatalf("statement: %v %x", err, hashes)
	}
	state = [][]byte{h3}
	if !k.Round(ctx) {
		t.Fatal("no statement of the new set")
	}
	if st, hashes := k.Get(); Verify(st, hashes, fp, v.m, now) != nil || !Contains(hashes, h3) || Contains(hashes, h1) {
		t.Fatal("the statement of the new set")
	}
	if raw := k.AnswerRaw(ctx, []byte("junk")); raw != nil {
		t.Error("an answer to a body that is not a statement")
	}
}

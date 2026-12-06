package credkey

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
	for i := 0; i < 3; i++ {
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

// TestStatement (ADR-0078, S-157): a statement needs more than half of the voters, the key of their state, the
// network, the manifest version, and an age of at most MaxAge.
func TestStatement(t *testing.T) {
	v := newVoters(t)
	fp := []byte("fingerprint of the network")
	key := bytes.Repeat([]byte{7}, 32)
	forged := bytes.Repeat([]byte{9}, 32)
	now := time.Date(2026, 12, 5, 20, 17, 0, 0, time.UTC)
	hour := Hour(now)
	body, err := Body(fp, 5, key, hour)
	if err != nil {
		t.Fatal(err)
	}
	// A voter signs only the key of its state, its manifest version, its network, and an hour near its clock.
	if Answer(v.signers[0], fp, 5, forged, now, body) != nil {
		t.Error("a voter signs a key that is not the key of its state")
	}
	if Answer(v.signers[0], fp, 5, nil, now, body) != nil {
		t.Error("a voter signs while a new key is due (no key)")
	}
	if Answer(v.signers[0], fp, 6, key, now, body) != nil || Answer(v.signers[0], []byte("other"), 5, key, now, body) != nil {
		t.Error("a voter signs for another manifest version or network")
	}
	if Answer(v.signers[0], fp, 5, key, now.Add(3*time.Hour), body) != nil {
		t.Error("a voter signs an old hour")
	}
	// S-172: not a later hour (a statement would live longer than MaxAge); some minutes for the clocks of the nodes.
	if Answer(v.signers[0], fp, 5, key, now.Add(-time.Hour), body) != nil {
		t.Error("a voter signs an hour that did not start")
	}
	if Answer(v.signers[0], fp, 5, key, time.UnixMilli(hour).Add(-5*time.Minute), body) == nil {
		t.Error("a voter whose clock is 5 minutes behind does not sign")
	}
	one := Answer(v.signers[0], fp, 5, key, now, body)
	two := Answer(v.signers[1], fp, 5, key, now, body)
	if one == nil || two == nil {
		t.Fatal("a voter does not sign a valid statement")
	}
	// One node alone (also with a non-voter): not valid.
	if _, err := Verify(freshness.Merge(one, Answer(v.nv, fp, 5, key, now, body)), fp, v.m, now); err == nil {
		t.Error("one voter and a non-voter are valid")
	}
	both := freshness.Merge(one, two)
	got, err := Verify(both, fp, v.m, now)
	if err != nil || !bytes.Equal(got[:], key) {
		t.Fatalf("valid statement: %x %v", got, err)
	}
	// A node that is not honest signs its own key: not valid.
	fbody, _ := Body(fp, 5, forged, hour)
	f, _ := sign.Sign(sign.PurposeCredentialKey, fbody, v.signers[2])
	if _, err := Verify(f, fp, v.m, now); err == nil {
		t.Error("the statement of one node is valid")
	}
	// The signatures of the freshness statement are not valid for the credential key (the purpose).
	fr, _ := sign.Sign(sign.PurposeFreshness, body, v.signers[0])
	fr2, _ := sign.Sign(sign.PurposeFreshness, body, v.signers[1])
	if _, err := Verify(freshness.Merge(fr, fr2), fp, v.m, now); err == nil {
		t.Error("signatures of another purpose are valid")
	}
	// Another manifest version, another network, too old, in the future, no statement.
	if _, err := Verify(both, fp, &signv1.Manifest{Version: 6, Nodes: v.m.Nodes}, now); !errors.Is(err, ErrOtherVersion) {
		t.Errorf("another manifest version: %v", err)
	}
	if _, err := Verify(both, []byte("other"), v.m, now); err == nil {
		t.Error("valid for another network")
	}
	if _, err := Verify(both, fp, v.m, now.Add(MaxAge+time.Hour)); err == nil {
		t.Error("a stale statement is valid")
	}
	if _, err := Verify(both, fp, v.m, now.Add(-3*time.Hour)); err == nil {
		t.Error("a statement from the future is valid")
	}
	if _, err := Verify(both, fp, v.m, time.UnixMilli(hour).Add(-time.Hour)); err == nil {
		t.Error("a statement of 1 hour in the future is valid (S-172)")
	}
	if _, err := Verify(both, fp, v.m, time.UnixMilli(hour).Add(-20*time.Minute)); err != nil {
		t.Errorf("a device clock 20 minutes behind: %v", err)
	}
	if _, err := Verify(nil, fp, v.m, now); !errors.Is(err, ErrNoStatement) {
		t.Errorf("no statement: %v", err)
	}
}

// TestKeeper: the keeper makes a statement with the other voters, gives none without a key of the state, and a new
// one after a new key.
func TestKeeper(t *testing.T) {
	v := newVoters(t)
	fp := []byte("fp")
	key := bytes.Repeat([]byte{7}, 32)
	now := time.Date(2026, 12, 5, 20, 17, 0, 0, time.UTC)
	var state []byte
	byID := map[string]sign.Signer{"a": v.signers[0], "b": v.signers[1], "c": v.signers[2]}
	k := &Keeper{Signer: v.signers[0], Fingerprint: fp, NodeID: "a", Manifest: func() *signv1.Manifest { return v.m },
		Key: func(context.Context) []byte { return state },
		Ask: func(_ context.Context, id string, body []byte) ([]byte, error) {
			s := Answer(byID[id], fp, 5, state, now, body)
			if s == nil {
				return nil, nil
			}
			return proto.Marshal(s)
		},
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if k.Round(ctx) || k.Get() != nil {
		t.Fatal("a statement without a key of the state")
	}
	state = key
	if !k.Round(ctx) {
		t.Fatal("no statement")
	}
	got, err := Verify(k.Get(), fp, v.m, now)
	if err != nil || !bytes.Equal(got[:], key) {
		t.Fatalf("statement: %x %v", got, err)
	}
	// A new key is due: no statement.
	state = nil
	if k.Round(ctx) || k.Get() != nil {
		t.Fatal("a statement while a new key is due")
	}
	newKey := bytes.Repeat([]byte{8}, 32)
	state = newKey
	if !k.Round(ctx) {
		t.Fatal("no statement of the new key")
	}
	if got, err := Verify(k.Get(), fp, v.m, now); err != nil || !bytes.Equal(got[:], newKey) {
		t.Fatalf("statement of the new key: %x %v", got, err)
	}
}

// TestKeeperBadVoter (S-166): a voter that answers with a bad signature of its key does not stop the statement of
// the others.
func TestKeeperBadVoter(t *testing.T) {
	v := newVoters(t)
	fp := []byte("fp")
	key := bytes.Repeat([]byte{7}, 32)
	now := time.Date(2026, 12, 5, 20, 17, 0, 0, time.UTC)
	byID := map[string]sign.Signer{"a": v.signers[0], "b": v.signers[1], "c": v.signers[2]}
	k := &Keeper{Signer: v.signers[0], Fingerprint: fp, NodeID: "a", Manifest: func() *signv1.Manifest { return v.m },
		Key: func(context.Context) []byte { return key },
		Ask: func(_ context.Context, id string, body []byte) ([]byte, error) {
			s := Answer(byID[id], fp, 5, key, now, body)
			if s != nil && id == "c" { // a compromised voter: its key ID, a bad signature
				s.Signatures[0].Signature = make([]byte, len(s.Signatures[0].Signature))
			}
			if s == nil {
				return nil, nil
			}
			return proto.Marshal(s)
		},
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if !k.Round(context.Background()) {
		t.Fatal("one voter with a bad signature stopped the statement")
	}
	if _, err := Verify(k.Get(), fp, v.m, now); err != nil {
		t.Fatal(err)
	}
}

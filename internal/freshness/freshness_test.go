package freshness

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func TestFreshness(t *testing.T) {
	fp := []byte("fingerprint of the network")
	var signers []sign.Signer
	m := &signv1.Manifest{Version: 5}
	for i := 0; i < 3; i++ {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key})
	}
	// A non-voter does not count.
	nv, _, _ := sign.GenerateEd25519()
	m.Nodes = append(m.Nodes, &signv1.ManifestNode{Role: signv1.ManifestNode_ROLE_NONVOTER, ApiPubkey: nv.Public().Key})

	now := time.Date(2026, 11, 27, 22, 17, 0, 0, time.UTC)
	hour := Hour(now)
	body, err := Body(fp, 5, hour)
	if err != nil {
		t.Fatal(err)
	}
	one := Answer(signers[0], fp, 5, now, body)
	two := Answer(signers[1], fp, 5, now.Add(30*time.Minute), body)
	if one == nil || two == nil {
		t.Fatal("a voter does not sign a valid statement")
	}
	if _, err := Verify(one, fp, m); err == nil {
		t.Error("one of three voters is valid")
	}
	both := Merge(one, two, two, Answer(nv, fp, 5, now, body))
	got, err := Verify(both, fp, m)
	if err != nil {
		t.Fatal(err)
	}
	if got.UnixMilli() != hour {
		t.Errorf("time %v", got)
	}
	// Not for another manifest version or network.
	m6 := &signv1.Manifest{Version: 6, Nodes: m.Nodes}
	if _, err := Verify(both, fp, m6); err == nil {
		t.Error("valid for another manifest version")
	}
	if _, err := Verify(both, []byte("other"), m); err == nil {
		t.Error("valid for another network")
	}
	// A voter signs only its newest manifest, its network, a whole hour near its clock.
	for name, c := range map[string]struct {
		current uint64
		fp      []byte
		now     time.Time
		timeMs  int64
	}{
		"an older manifest": {6, fp, now, hour},
		"another network":   {5, []byte("other"), now, hour},
		"far in the future": {5, fp, now, hour + (3 * time.Hour).Milliseconds()},
		// S-184: the next hour is 43 minutes ahead of the clock: a waiting time would end early.
		"the next hour":    {5, fp, now, hour + time.Hour.Milliseconds()},
		"far in the past":  {5, fp, now, hour - (3 * time.Hour).Milliseconds()},
		"not a whole hour": {5, fp, now, hour + 1},
	} {
		b, _ := Body(fp, 5, c.timeMs)
		if Answer(signers[2], c.fp, c.current, c.now, b) != nil {
			t.Errorf("%s: signed", name)
		}
	}
	if Answer(signers[2], fp, 5, now, []byte("garbage")) != nil {
		t.Error("signed garbage")
	}
}

// TestKeeper: the keeper of a node makes a statement with the signatures of the other voters, and a new one for a
// new manifest version or a new hour.
func TestKeeper(t *testing.T) {
	fp := []byte("fp")
	var signers []sign.Signer
	m := &signv1.Manifest{Version: 2}
	for _, id := range []string{"n1", "n2", "n3"} {
		s, _, _ := sign.GenerateEd25519()
		signers = append(signers, s)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key})
	}
	now := time.Date(2026, 11, 27, 22, 5, 0, 0, time.UTC)
	cur := m
	k := &Keeper{Signer: signers[0], Fingerprint: fp, NodeID: "n1", Manifest: func() *signv1.Manifest { return cur },
		Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler),
		Ask: func(_ context.Context, id string, body []byte) ([]byte, error) {
			if id != "n2" { // n3 does not answer: n1 and n2 are a majority
				return nil, errors.New("down")
			}
			return proto.Marshal(Answer(signers[1], fp, cur.GetVersion(), now, body))
		}}
	if !k.due(2) || !k.Round(context.Background()) || k.due(2) {
		t.Fatal("no statement with two of three voters")
	}
	if _, err := Verify(k.Get(), fp, m); err != nil {
		t.Fatal(err)
	}
	if !k.due(3) {
		t.Error("not due for a new manifest version")
	}
	now = now.Add(time.Hour)
	if !k.due(2) {
		t.Error("not due in a new hour")
	}
}

// TestKeeperBadVoter (S-166): a voter that answers with a bad signature of its key does not stop the statement of
// the others.
func TestKeeperBadVoter(t *testing.T) {
	fp := []byte("fp")
	var signers []sign.Signer
	m := &signv1.Manifest{Version: 2}
	for _, id := range []string{"n1", "n2", "n3"} {
		s, _, _ := sign.GenerateEd25519()
		signers = append(signers, s)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key})
	}
	now := time.Date(2026, 11, 27, 22, 5, 0, 0, time.UTC)
	k := &Keeper{Signer: signers[0], Fingerprint: fp, NodeID: "n1", Manifest: func() *signv1.Manifest { return m },
		Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler),
		Ask: func(_ context.Context, id string, body []byte) ([]byte, error) {
			s := Answer(signers[1], fp, m.GetVersion(), now, body)
			if id == "n3" { // a compromised voter: its key ID, a bad signature
				s = Answer(signers[2], fp, m.GetVersion(), now, body)
				s.Signatures[0].Signature = make([]byte, len(s.Signatures[0].Signature))
			}
			return proto.Marshal(s)
		}}
	if !k.Round(context.Background()) {
		t.Fatal("one voter with a bad signature stopped the statement")
	}
	if _, err := Verify(k.Get(), fp, m); err != nil {
		t.Fatal(err)
	}
}

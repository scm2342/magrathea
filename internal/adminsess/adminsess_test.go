package adminsess

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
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

var fp = []byte("fingerprint of the network")

func session() *signv1.AdminSessionStatement {
	return &signv1.AdminSessionStatement{DeviceId: "dev_1", StartMs: 1_800_000_000_000, UntilMs: math.MaxInt64,
		Scopes: []string{"network", "state"}, GrantHash: bytes.Repeat([]byte{7}, 32)}
}

// TestStatement (plan 65 §5, question 561): a voter signs only a session of its state, for the own network, the
// newest manifest and an hour near its clock; a statement needs more than half of the voters, the device, and an age
// of at most MaxAge.
func TestStatement(t *testing.T) {
	v := newVoters(t)
	now := time.Date(2026, 12, 23, 20, 17, 0, 0, time.UTC)
	body, err := Body(fp, 5, session(), Hour(now))
	if err != nil {
		t.Fatal(err)
	}
	state := []*signv1.AdminSessionStatement{session()}
	for name, other := range map[string]func(s *signv1.AdminSessionStatement){
		"another start":      func(s *signv1.AdminSessionStatement) { s.StartMs++ },
		"another end":        func(s *signv1.AdminSessionStatement) { s.UntilMs = 1_800_000_100_000 },
		"another scope":      func(s *signv1.AdminSessionStatement) { s.Scopes = []string{"logs", "network", "state"} },
		"MCP":                func(s *signv1.AdminSessionStatement) { s.Mcp = true },
		"another grant hash": func(s *signv1.AdminSessionStatement) { s.GrantHash = bytes.Repeat([]byte{8}, 32) },
		"another device":     func(s *signv1.AdminSessionStatement) { s.DeviceId = "dev_2" },
	} {
		s := session()
		other(s)
		if Answer(v.signers[0], fp, 5, []*signv1.AdminSessionStatement{s}, now, body) != nil {
			t.Errorf("a voter signs a session that its state does not have: %s", name)
		}
	}
	if Answer(v.signers[0], fp, 6, state, now, body) != nil || Answer(v.signers[0], []byte("other"), 5, state, now, body) != nil {
		t.Error("a voter signs for another manifest version or network")
	}
	if Answer(v.signers[0], fp, 5, state, now.Add(3*time.Hour), body) != nil ||
		Answer(v.signers[0], fp, 5, state, now.Add(-time.Hour), body) != nil {
		t.Error("a voter signs an old hour or an hour that did not start")
	}
	one := Answer(v.signers[0], fp, 5, state, now, body)
	two := Answer(v.signers[1], fp, 5, state, now, body)
	if one == nil || two == nil {
		t.Fatal("a voter does not sign a session of its state")
	}
	if _, err := Verify(freshness.Merge(one, Answer(v.nv, fp, 5, state, now, body)), fp, v.m, "dev_1", now); err == nil {
		t.Error("one voter and a non-voter are valid")
	}
	st := freshness.Merge(one, two)
	got, err := Verify(st, fp, v.m, "dev_1", now)
	if err != nil || got.GetStartMs() != session().GetStartMs() || got.GetUntilMs() != math.MaxInt64 {
		t.Fatalf("a statement of two of three voters: %v %v", got, err)
	}
	if _, err := Verify(st, fp, v.m, "dev_2", now); err == nil {
		t.Error("the statement of another device is valid")
	}
	if _, err := Verify(st, fp, v.m, "dev_1", now.Add(MaxAge+time.Minute)); err == nil {
		t.Error("an old statement is valid")
	}
	if _, err := Verify(st, []byte("other"), v.m, "dev_1", now); err == nil {
		t.Error("the statement of another network is valid")
	}
	if _, err := Verify(nil, fp, v.m, "dev_1", now); err == nil {
		t.Error("no statement is valid")
	}
}

// TestKeeper: the keeper of a node makes the statement of each open session of its state with the other voters, keeps
// it for the hour, makes a new one for a changed session, and drops the statement of a session that ended. A session
// that only this node has gets no statement.
func TestKeeper(t *testing.T) {
	v := newVoters(t)
	now := time.Date(2026, 12, 23, 20, 17, 0, 0, time.UTC)
	states := [][]*signv1.AdminSessionStatement{{session()}, {session()}, {session()}}
	keepers := make([]*Keeper, 3)
	var asked atomic.Int32 // the keeper asks in parallel (S-514)
	for i := range keepers {
		keepers[i] = &Keeper{Signer: v.signers[i], Fingerprint: fp, NodeID: v.m.GetNodes()[i].GetId(),
			Manifest: func() *signv1.Manifest { return v.m },
			Sessions: func(context.Context) ([]*signv1.AdminSessionStatement, error) { return states[i], nil },
			Now:      func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	}
	for i := range keepers {
		keepers[i].Ask = func(ctx context.Context, node string, body []byte) ([]byte, error) {
			asked.Add(1)
			for j, n := range v.m.GetNodes()[:3] {
				if n.GetId() == node {
					return keepers[j].AnswerRaw(ctx, body), nil
				}
			}
			return nil, nil
		}
	}
	k := keepers[0]
	st := k.Ensure(t.Context(), "dev_1", session().GetStartMs()) // the first query of the admin: a round at once
	if st == nil || k.Get("dev_1") != st {
		t.Fatal("Ensure made no statement")
	}
	if got, err := Verify(st, fp, v.m, "dev_1", now); err != nil || got.GetTimeMs() != Hour(now) {
		t.Fatalf("the statement of the keeper: %v %v", got, err)
	}
	before := asked.Load()
	k.Round(t.Context())
	if asked.Load() != before || k.Get("dev_1") != st {
		t.Error("a new statement in the same hour")
	}
	// A new end of the session: a new statement; the old one is gone.
	for i := range states {
		states[i][0].UntilMs = 1_800_000_100_000
	}
	k.Round(t.Context())
	if got, err := Verify(k.Get("dev_1"), fp, v.m, "dev_1", now); err != nil || got.GetUntilMs() != 1_800_000_100_000 {
		t.Fatalf("after a change of the session: %v %v", got, err)
	}
	// A new session in the same hour (the old one ended before the round): Ensure makes a new statement at once.
	for i := range states {
		states[i][0].StartMs += 1000
	}
	got, err := Verify(k.Ensure(t.Context(), "dev_1", states[0][0].GetStartMs()), fp, v.m, "dev_1", now)
	if err != nil || got.GetStartMs() != states[0][0].GetStartMs() {
		t.Fatalf("Ensure for a new session: %v %v", got, err)
	}
	// Only this node has the session (the others: it ended): no statement.
	states[1], states[2] = nil, nil
	states[0] = []*signv1.AdminSessionStatement{session()}
	k.Round(t.Context())
	if k.Get("dev_1") != nil {
		t.Error("a statement of a session that only one voter has")
	}
	// The session ended on this node too: nothing to keep.
	states[0] = nil
	k.Round(t.Context())
	if k.Get("dev_1") != nil {
		t.Error("a statement of a session that ended")
	}
	if k.AnswerRaw(t.Context(), []byte("not a statement")) != nil {
		t.Error("an answer to a body that is not a statement")
	}
}

// TestKeeperAsksInParallel (S-514, SR-2026-12-23): the keeper asks all voters at the same time: a voter that waits does
// not delay the question to the next one.
func TestKeeperAsksInParallel(t *testing.T) {
	v := newVoters(t)
	now := time.Date(2026, 12, 23, 20, 17, 0, 0, time.UTC)
	k := &Keeper{Signer: v.signers[0], Fingerprint: fp, NodeID: v.m.GetNodes()[0].GetId(),
		Manifest: func() *signv1.Manifest { return v.m },
		Sessions: func(context.Context) ([]*signv1.AdminSessionStatement, error) {
			return []*signv1.AdminSessionStatement{session()}, nil
		},
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var mu sync.Mutex
	waiting, both := 0, make(chan struct{})
	k.Ask = func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
		mu.Lock()
		if waiting++; waiting == 2 {
			close(both)
		}
		mu.Unlock()
		select {
		case <-both: // each voter answers only when the other one has its question too
		case <-time.After(2 * time.Second):
			t.Error("a voter waits for the answer of another one")
		}
		return nil, nil
	}
	k.Round(t.Context())
	if waiting < 2 {
		t.Errorf("%d voters asked", waiting)
	}
}

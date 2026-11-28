package manifest

import (
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestVoteKeys (ADR-0048): a voter with a vote key votes only with it; the signature of its node key does not
// count. A voter without a vote key votes with its node key.
func TestVoteKeys(t *testing.T) {
	a, b := newNode(t, "nod_a"), newNode(t, "nod_b")
	va := newNode(t, "vote_a")
	c, _ := start(t, nil, a, b)
	mm := manifestOf(nil, a, b)
	mm.Nodes[0].VotePubkey = va.s.Public().Key // a gets a vote key; signed by the old voters (a, b)
	if err := c.Append(next(t, c, mm, a.s, b.s)); err != nil {
		t.Fatal(err)
	}
	// The next manifest: the node key of a does not count any more, its vote key does.
	plain := manifestOf(nil, a, b)
	plain.Nodes[0].VotePubkey = va.s.Public().Key
	plain.Nodes[1].Name = "renamed"
	if err := c.Append(next(t, c, plain, a.s, b.s)); err == nil {
		t.Fatal("accepted with the node key of a voter with a vote key")
	}
	if err := c.Append(next(t, c, plain, va.s, b.s)); err != nil {
		t.Fatalf("vote key of a and node key of b: %v", err)
	}
	// Both keys of a: the signatures of a count once.
	again := proto.Clone(plain).(*signv1.Manifest)
	again.Nodes[1].Name = "again"
	if err := c.Append(next(t, c, again, a.s, va.s)); err == nil {
		t.Fatal("one voter (two keys) is a majority of two")
	}
	if got := VoterIdentities(c.Current()); len(got) != 2 || string(got[0].Key) != string(a.s.Public().Key) {
		t.Errorf("identities %v", got)
	}
	_ = sign.Majority
}

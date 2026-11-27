package freshness

import (
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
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
		"far in the past":   {5, fp, now, hour - (3 * time.Hour).Milliseconds()},
		"not a whole hour":  {5, fp, now, hour + 1},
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

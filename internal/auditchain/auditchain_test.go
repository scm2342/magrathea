package auditchain

import "testing"

func chain(n int) []Linked {
	var out []Linked
	var prev []byte
	for i := range n {
		e := Event{ID: "aud_" + string(rune('a'+i)), TimeMs: int64(1000 + i), NodeID: "n1", Actor: "usr_1", Action: "login",
			Target: "ses_1", Details: []byte(`{"x":1}`)}
		h := Hash(prev, e)
		out = append(out, Linked{Event: e, Seq: uint64(i + 1), Prev: prev, Hash: h})
		prev = h
	}
	return out
}

func TestVerify(t *testing.T) {
	c := chain(5)
	if n, err := Verify(c); err != nil || n != 4 {
		t.Fatalf("a valid chain: %d %v", n, err)
	}
	changed := chain(5)
	changed[2].Actor = "usr_2"
	if _, err := Verify(changed); err == nil {
		t.Error("a changed event")
	}
	// A removed event: the next one does not follow the one before it, by its number; a forged number breaks
	// the link.
	removed := append(chain(5)[:2], chain(5)[3:]...)
	if n, err := Verify(removed); err != nil || n != 2 {
		t.Errorf("a gap of numbers is not a link: %d %v", n, err)
	}
	renumbered := append(chain(5)[:2], chain(5)[3:]...)
	renumbered[2].Seq = 3
	if _, err := Verify(renumbered); err == nil {
		t.Error("a removed event with a forged number")
	}
	// The fields are separated: moving bytes from one field to the next changes the hash.
	a := Event{Actor: "ab", Action: "c"}
	b := Event{Actor: "a", Action: "bc"}
	if string(Hash(nil, a)) == string(Hash(nil, b)) {
		t.Error("the fields are not separated")
	}
}

package dpapi

import (
	"bytes"
	"testing"
)

// TestRoundTrip: a blob opens with its name, not with another name, and not after a change.
func TestRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	b, err := Protect(key, "agent-key")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, key) {
		t.Fatal("the blob contains the key")
	}
	got, err := Unprotect(b, "agent-key")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Unprotect = %x, %v", got, err)
	}
	if _, err := Unprotect(b, "nebula-key"); err == nil {
		t.Fatal("the blob opened with another name")
	}
	bad := append([]byte(nil), b...)
	bad[len(bad)-1] ^= 1
	if _, err := Unprotect(bad, "agent-key"); err == nil {
		t.Fatal("a changed blob opened")
	}
	if _, err := Protect(nil, "x"); err == nil {
		t.Fatal("Protect of no data")
	}
}

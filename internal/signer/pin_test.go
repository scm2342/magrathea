package signer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPinFingerprint (release 0.18, question 179): the root step writes the network fingerprint into the directory
// of the signer only when it has none: from the explicit value, else from node.json of the server; a different
// node.json later gives a warning and changes nothing; a different explicit value is refused.
func TestPinFingerprint(t *testing.T) {
	dir, sdir := t.TempDir(), t.TempDir()
	node := filepath.Join(sdir, "node.json")
	write := func(fp string) {
		if err := os.WriteFile(node, []byte(`{"network_fingerprint": "`+fp+`"}`), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, FingerprintFile))
		return strings.TrimSpace(string(b))
	}
	// No node.json yet (a node before its init): nothing.
	if warn, err := PinFingerprint(dir, "", node); err != nil || warn != "" || read() != "" {
		t.Fatalf("without node.json: %q %v %q", warn, err, read())
	}
	write("aa11")
	if warn, err := PinFingerprint(dir, "", node); err != nil || warn != "" || read() != "aa11" {
		t.Fatalf("the first pin: %q %v %q", warn, err, read())
	}
	write("bb22") // the server changed node.json: the pin stays
	if warn, err := PinFingerprint(dir, "", node); err != nil || !strings.Contains(warn, "bb22") || read() != "aa11" {
		t.Fatalf("a different node.json: %q %v %q", warn, err, read())
	}
	if _, err := PinFingerprint(dir, "cc33", node); err == nil || read() != "aa11" {
		t.Fatalf("a different explicit value: %v %q", err, read())
	}
	if _, err := PinFingerprint(dir, "AA11", node); err != nil {
		t.Errorf("the same explicit value (other case): %v", err)
	}
	if _, err := PinFingerprint(t.TempDir(), "zz", node); err == nil {
		t.Error("an explicit value that is not hex")
	}
}

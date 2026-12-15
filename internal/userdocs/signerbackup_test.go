package userdocs

import (
	"strings"
	"testing"
)

// TestNoBackupOfSignerKeys (S-364, SR-2026-12-15b): one rule on each system: no backup of the folder of the signer
// (the wrapping key and the key files together are all keys of the node); a node without its keys joins again.
func TestNoBackupOfSignerKeys(t *testing.T) {
	page, err := Read("doc/installation.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(strings.Fields(page), " "), "keep the file in the backup") {
		t.Error("doc/installation.md tells to keep the wrapping key of the signer in the backup of the host")
	}
}

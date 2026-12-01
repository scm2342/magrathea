package signer

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scm2342/magrathea/internal/generation"
)

// PinFingerprint writes the network fingerprint into the directory of the signer when it has none (release 0.18,
// question 179): the explicit value (hex), else the one of node.json of the server node (the root step before the
// start of the signer: at the first start of a new node, or at the first start of 0.18). A fingerprint that is
// there stays: a different explicit value is an error, a different node.json gives a warning (the server process
// can write node.json).
func PinFingerprint(dir, explicit, nodeJSON string) (warning string, err error) {
	if explicit != "" {
		if _, err := hex.DecodeString(explicit); err != nil {
			return "", fmt.Errorf("signer: the fingerprint %q is not hex", explicit)
		}
		explicit = strings.ToLower(explicit)
	}
	path := filepath.Join(dir, FingerprintFile)
	cur := ""
	if b, err := os.ReadFile(path); err == nil {
		cur = strings.ToLower(strings.TrimSpace(string(b)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	want, from := explicit, "the explicit value"
	if want == "" {
		var n struct {
			Fingerprint string `json:"network_fingerprint"`
		}
		b, err := os.ReadFile(nodeJSON)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil // a node before its init: the next start
		}
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(b, &n); err != nil {
			return "", fmt.Errorf("signer: %s: %w", nodeJSON, err)
		}
		want, from = strings.ToLower(n.Fingerprint), nodeJSON
	}
	switch {
	case want == "" || want == cur:
		return "", nil
	case cur == "":
		return "", generation.WriteFileAtomic(path, []byte(want+"\n"), 0o644)
	case explicit != "":
		return "", fmt.Errorf("signer: the signer has the network fingerprint %s, not %s", cur, want)
	}
	return fmt.Sprintf("signer: %s has the network fingerprint %s; the signer keeps its own %s", from, want, cur), nil
}

// RepairFingerprint sets the pin of the signer again (S-08, question 231): as root, with the fingerprint that the
// admin gives (as at server join). The mark of the requirement stays: there is no way back to the legacy mode.
func RepairFingerprint(dir, fingerprint string) error {
	b, err := hex.DecodeString(strings.TrimSpace(fingerprint))
	if err != nil || len(b) != 32 {
		return fmt.Errorf("signer: the fingerprint %q is not 64 hex digits", fingerprint)
	}
	return generation.WriteFileAtomic(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(b)+"\n"), 0o644)
}

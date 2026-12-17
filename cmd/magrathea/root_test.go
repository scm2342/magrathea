//go:build !magrathea_agent

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/rootsign"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestRootCommands (ADR-0044, F10): root init makes the key and prints its public key; root sign shows a request,
// asks, and writes a signature that the detached flow accepts.
func TestRootCommands(t *testing.T) {
	dir := t.TempDir()
	key, pass := filepath.Join(dir, "root.key"), filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"root", "init", "-out", key, "-passphrase-file", pass}, &out, &errb); code != 0 {
		t.Fatalf("init: %d %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	pub, err := rootsign.ParsePublicKey(lines[len(lines)-1])
	if err != nil {
		t.Fatalf("init output %q: %v", out.String(), err)
	}
	// M-01 (release 0.20, question 207): the root key is a single point of loss: the warning to back it up.
	if !strings.Contains(errb.String(), "backup") || !strings.Contains(errb.String(), "passphrase") {
		t.Errorf("init without the warning about the backup: %q", errb.String())
	}
	if code := run([]string{"root", "init", "-out", key, "-passphrase-file", pass}, &out, &errb); code == 0 {
		t.Error("init over an existing key")
	}
	out.Reset()
	if code := run([]string{"root", "pub", "-root-key", key, "-root-passphrase-file", pass}, &out, &errb); code != 0 ||
		strings.TrimSpace(out.String()) != rootsign.PublicKeyText(pub) {
		t.Fatalf("pub: %d %q", code, out.String())
	}

	msg := sign.Message(sign.PurposeNodeCert, []byte("the node certificate"))
	req, err := rootsign.NewRequest(pub, msg)
	if err != nil {
		t.Fatal(err)
	}
	reqFile := filepath.Join(dir, "root-request-1.mgroot")
	if err := os.WriteFile(reqFile, []byte(req), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := stdin
	defer func() { stdin = saved }()
	stdin = strings.NewReader("n\n")
	out.Reset()
	if code := run([]string{"root", "sign", "-root-key", key, "-root-passphrase-file", pass, reqFile}, &out, &errb); code == 0 {
		t.Fatal("signed without a yes")
	}
	if !strings.Contains(out.String(), "Purpose: node-cert") {
		t.Errorf("no description: %q", out.String())
	}
	// The question and the refusal on stderr; the refusal names -yes.
	if !strings.Contains(errb.String(), "Sign it? [y/N]") || !strings.Contains(errb.String(), "-yes") {
		t.Errorf("the question: stdout %q, stderr %q", out.String(), errb.String())
	}
	stdin = strings.NewReader("Yes\n") // y or yes, in any case
	if code := run([]string{"root", "sign", "-root-key", key, "-root-passphrase-file", pass, reqFile}, &out, &errb); code != 0 {
		t.Fatalf("sign with Yes: %s", errb.String())
	}
	stdin = strings.NewReader("y\n")
	if code := run([]string{"root", "sign", "-root-key", key, "-root-passphrase-file", pass, reqFile}, &out, &errb); code != 0 {
		t.Fatalf("sign: %s", errb.String())
	}
	sigText, err := os.ReadFile(reqFile + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootsign.Check(req, string(sigText), pub); err != nil {
		t.Fatal(err)
	}
	// Readable for the command that waits for it (server init runs as the user magrathea; a bug of 0.16: 0600).
	if fi, err := os.Stat(reqFile + ".sig"); err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o644) {
		t.Errorf("the signature file: %v, %v (want 0644)", fi.Mode().Perm(), err)
	}
}

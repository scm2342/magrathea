//go:build !magrathea_agent

package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// TestRootFlags: -root-key gives the signer of the key file; -root-key with -root-detached is refused; without a
// root flag, no signer.
func TestRootFlags(t *testing.T) {
	dir := t.TempDir()
	key, pass := filepath.Join(dir, "root.key"), filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	priv, err := makeRootKey(key, pass, nil, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(args ...string) rootFlags {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		rf := addRootFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return rf
	}
	x := cmdIO{stdout: os.Stdout, stderr: os.Stderr}
	if s, err := parse().signer(t.Context(), nil, x); s != nil || err != nil {
		t.Errorf("no flags: %v %v", s, err)
	}
	s, err := parse("-root-key", key, "-root-passphrase-file", pass).signer(t.Context(), nil, x)
	if err != nil {
		t.Fatalf("-root-key: %v", err)
	}
	if string(s.Public().Key) != string(priv[32:]) { // an Ed25519 private key ends with its public key
		t.Error("the signer has another key")
	}
	if _, err := parse("-root-key", key, "-root-detached").signer(t.Context(), nil, x); err == nil {
		t.Error("-root-key and -root-detached")
	}
}

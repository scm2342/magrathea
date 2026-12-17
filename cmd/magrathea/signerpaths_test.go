//go:build !magrathea_agent

package main

import (
	"flag"
	"io"
	"testing"
)

// TestSignerDefaults (S-365, SR-2026-12-15b): the defaults of magrathea signer are the paths of the system (the
// repair of the documentation, `signer -repair-fingerprint`, runs without -dir also on OpenBSD and FreeBSD), and the
// supervisor of the BSDs uses the same paths.
func TestSignerDefaults(t *testing.T) {
	needServerNode(t)
	fs := flag.NewFlagSet("signer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	signerMain(fs, cmdIO{stdout: io.Discard, stderr: io.Discard})
	if got := fs.Lookup("dir").DefValue; got != defaultSignerDir {
		t.Errorf("-dir %q, want %q", got, defaultSignerDir)
	}
	if got := fs.Lookup("socket").DefValue; got != defaultSignerSocket {
		t.Errorf("-socket %q, want %q", got, defaultSignerSocket)
	}
	if bsdServerPaths.signerDir != "/var/db/magrathea-signer" || bsdServerPaths.signerSocket() !=
		"/var/run/magrathea-signer/signer.sock" {
		t.Errorf("the paths of the BSDs: %+v", bsdServerPaths)
	}
}

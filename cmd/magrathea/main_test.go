package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"frobnicate"}, &out, &errOut); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), `unknown command "frobnicate"`) {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestRunNoCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if nebulaVersion != "1.12.0" {
		t.Fatalf("embedded nebula version = %q, want 1.12.0 (plans/spikes/README.md)", nebulaVersion)
	}
	if !strings.Contains(out.String(), "nebula "+nebulaVersion) {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestServerInitWithRoot(t *testing.T) {
	dir := t.TempDir()
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"server", "init", "-dir", filepath.Join(dir, "node"), "-network", "home", "-owner", "alice",
		"-node-name", "n1", "-endpoint", "192.0.2.1", "-root-key", filepath.Join(dir, "root.key"),
		"-root-passphrase-file", pass, "-nebula-socket", filepath.Join(dir, "neb.sock")}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "MGJ1:") || !strings.Contains(out.String(), "Offline root key") {
		t.Errorf("output:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "node", "keys", "node-cert.pb")); err != nil {
		t.Errorf("NodeCert: %v", err)
	}
	if code := run([]string{"server", "init", "-dir", filepath.Join(dir, "other"), "-network", "home", "-owner", "alice",
		"-endpoint", "x"}, &out, &errOut); code == 0 {
		t.Error("init without -root-key and without -no-offline-root accepted")
	}
}

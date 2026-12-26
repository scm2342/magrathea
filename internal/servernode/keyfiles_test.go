package servernode

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/pem"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/testplatform"
)

func newWrap(t *testing.T) *WrapKeys {
	t.Helper()
	w := &WrapKeys{Server: make([]byte, 32), Nebula: make([]byte, 32), Protection: signer.ProtectionCredential}
	_, _ = rand.Read(w.Server)
	_, _ = rand.Read(w.Nebula)
	return w
}

// plainKeysDir writes the key files of a node of release 0.55 (plain) into a new key folder.
func plainKeysDir(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{
		credentialKeyFile:        []byte("-----BEGIN MAGRATHEA CREDENTIAL KEY-----\ncred\n"),
		shareKeyFile:             []byte("-----BEGIN MAGRATHEA CREDENTIAL SHARE KEY-----\nshare\n"),
		nebulaKeyFile:            []byte("-----BEGIN NEBULA X25519 PRIVATE KEY-----\nneb\n"),
		"wgb_1.nebula.key":       []byte("-----BEGIN NEBULA X25519 PRIVATE KEY-----\nbridge\n"),
		"wgb_1.wireguard.key":    []byte("d2lyZWd1YXJk\n"),
		"node.key":               []byte("the signer takes it"),
		"credential.key.tmp-123": []byte("a plain copy of an interrupted write"),
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, files
}

// TestKeyFilesMigrate (ADR-0100, plan 69 §3.3): the start encrypts each plain key file of the server process and
// removes the plain file after a test decryption; the plain files of nebula-key wait for the new generation; a
// leftover temporary file goes; the modes; the keys of the signer stay for the signer.
func TestKeyFilesMigrate(t *testing.T) {
	dir, files := plainKeysDir(t)
	w := newWrap(t)
	k, err := newKeyFiles(dir, w)
	if err != nil {
		t.Fatal(err)
	}
	pending, migrated, err := k.migrate()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(pending, " ") != "nebula.key wgb_1.nebula.key wgb_1.wireguard.key" || len(migrated) != 5 {
		t.Fatalf("pending %v, migrated %v", pending, migrated)
	}
	for _, n := range []string{credentialKeyFile, shareKeyFile, "credential.key.tmp-123"} {
		if fileExists(k.path(n)) {
			t.Errorf("%s stays", n)
		}
	}
	if !fileExists(k.path("node.key")) {
		t.Error("the migration removed a key file of the signer")
	}
	for n, mode := range map[string]os.FileMode{"credential.key.enc": 0o600, "credential-share.key.enc": 0o600,
		"nebula.key.enc": 0o640, "wgb_1.nebula.key.enc": 0o640, "wgb_1.wireguard.key.enc": 0o640} {
		fi, err := os.Stat(k.path(n))
		if err != nil {
			t.Fatal(err)
		}
		if testplatform.UnixModes() && fi.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v", n, fi.Mode().Perm(), mode)
		}
		raw, _ := os.ReadFile(k.path(n))
		if bytes.Contains(raw, files[strings.TrimSuffix(n, sealedExt)]) {
			t.Errorf("%s has the plain key", n)
		}
		if got, err := k.read(strings.TrimSuffix(n, sealedExt)); err != nil || !bytes.Equal(got, files[strings.TrimSuffix(n, sealedExt)]) {
			t.Errorf("read %s: %q %v", n, got, err)
		}
	}
	// The generation names nebula.key.enc.
	if k.nebulaKeyPath() != filepath.Join(dir, "nebula.key.enc") {
		t.Errorf("the Nebula key path %s", k.nebulaKeyPath())
	}
	// A start again (an interruption after the new generation): both files with the same key: no error, the
	// encrypted file wins.
	k2, _ := newKeyFiles(dir, w)
	pending, migrated, err = k2.migrate()
	if err != nil || len(pending) != 3 || len(migrated) != 0 {
		t.Fatalf("again: %v %v %v", pending, migrated, err)
	}
	for _, n := range pending {
		if err := k2.removePlain(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range pending {
		if fileExists(k2.path(n)) {
			t.Errorf("%s stays", n)
		}
	}
}

// TestKeyFilesStop (ADR-0100, plan 69 §3.3 and §3.4, the design review A4): two files with different keys, an
// encrypted file that the wrapping key does not open (a wrong key), and an encrypted file without a wrapping key
// stop the start; the plain file stays, and no new key is made.
func TestKeyFilesStop(t *testing.T) {
	w := newWrap(t)
	t.Run("different keys", func(t *testing.T) {
		dir, _ := plainKeysDir(t)
		k, _ := newKeyFiles(dir, w)
		if err := k.server.Write("credential.key.enc", []byte("another key")); err != nil {
			t.Fatal(err)
		}
		_, _, err := k.migrate()
		if err == nil || !strings.Contains(err.Error(), "credential.key and keys/credential.key.enc have different keys") {
			t.Fatalf("migrate: %v", err)
		}
		if !fileExists(k.path(credentialKeyFile)) {
			t.Error("the plain file went")
		}
	})
	t.Run("a wrong wrapping key", func(t *testing.T) {
		dir, _ := plainKeysDir(t)
		other, _ := newKeyFiles(dir, newWrap(t))
		if err := other.server.Write("credential.key.enc", []byte("x")); err != nil {
			t.Fatal(err)
		}
		k, _ := newKeyFiles(dir, w)
		_, _, err := k.migrate()
		if err == nil || !strings.Contains(err.Error(), "does not open with the wrapping key") {
			t.Fatalf("migrate: %v", err)
		}
		if !fileExists(k.path(credentialKeyFile)) {
			t.Error("the plain file went")
		}
		// The read of an encrypted file with a wrong key: an error, not "no key".
		_ = os.Remove(k.path(credentialKeyFile))
		if b, err := k.read(credentialKeyFile); err == nil || b != nil {
			t.Fatalf("read: %q %v", b, err)
		}
	})
	t.Run("no wrapping key", func(t *testing.T) {
		dir := t.TempDir()
		sealed, _ := newKeyFiles(dir, w)
		if err := sealed.write(shareKeyFile, []byte("share")); err != nil {
			t.Fatal(err)
		}
		plain, _ := newKeyFiles(dir, nil)
		if _, _, err := plain.migrate(); err == nil || !strings.Contains(err.Error(), "has no wrapping key") {
			t.Fatalf("migrate: %v", err)
		}
		if b, err := plain.read(shareKeyFile); err == nil || b != nil {
			t.Fatalf("read: %q %v", b, err)
		}
		if fileExists(plain.path(shareKeyFile)) {
			t.Error("a plain share key")
		}
	})
}

// TestKeyFilesNebulaKeyCanNotOpen (ADR-0100): the Nebula process has only nebula-key: it can not open the credential
// key (another key), and a file under another name does not open (the name in the additional data).
func TestKeyFilesNebulaKeyCanNotOpen(t *testing.T) {
	dir := t.TempDir()
	w := newWrap(t)
	k, _ := newKeyFiles(dir, w)
	if err := k.write(credentialKeyFile, []byte("cred")); err != nil {
		t.Fatal(err)
	}
	neb, _ := keystore.New(dir, w.Nebula)
	if _, err := neb.Read("credential.key.enc"); err == nil {
		t.Error("nebula-key opens the credential key")
	}
	raw, _ := os.ReadFile(k.path("credential.key.enc"))
	_ = os.WriteFile(k.path("nebula.key.enc"), raw, 0o640)
	if _, err := neb.Read("nebula.key.enc"); err == nil {
		t.Error("the credential key opens as nebula.key.enc")
	}
	if _, err := k.server.Read("nebula.key.enc"); err == nil {
		t.Error("the credential key opens under another name")
	}
}

func TestWeakerProtection(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"credential", "credential", "credential"}, {"credential", "host", "host"}, {"host", "credential", "host"},
		{"credential", "file", "file"}, {"file", "host", "file"}, {"host", "none", "none"}, {"none", "credential", "none"},
		{"credential", "tpm", "none"}, {"", "credential", "none"},
	} {
		if got := weakerProtection(c.a, c.b); got != c.want {
			t.Errorf("weakerProtection(%q, %q) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}

// TestKeyProtectionReport (plan 69 §3.6): without the signer process, the keys are plain (none); the report of a node
// with a signer is the weaker one (TestWeakerProtection).
func TestKeyProtectionReport(t *testing.T) {
	p, err := keyProtection(nil, func() string { return signer.ProtectionCredential })(context.Background())
	if err != nil || p != signer.ProtectionNone {
		t.Fatalf("%q %v", p, err)
	}
}

// TestRunEncryptsKeyFiles (ADR-0100, plan 69 §3.8, the first failing test): server init writes plain key files; the
// first start with the wrapping keys encrypts them; then keys/ has no plain key file of the server process, the
// Nebula configuration names nebula.key.enc, and a new share key is written only encrypted. A copy of the data
// directory without the wrapping keys opens no record of the credentials. The next start without a wrapping key
// stops, and makes no key.
func TestRunEncryptsKeyFiles(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Init(ctx, InitOptions{Dir: dir, Logger: log,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr}, NebulaSocket: filepath.Join(dir, "neb.sock")}}); err != nil {
		t.Fatal(err)
	}
	if left, _ := PlainKeyFiles(dir); len(left) == 0 {
		t.Fatal("server init wrote no plain key files")
	}
	credPEM, _ := os.ReadFile(filepath.Join(dir, "keys", credentialKeyFile))
	// A node without a share key (a node before 0.6): the start makes one, encrypted.
	if err := os.Remove(filepath.Join(dir, "keys", shareKeyFile)); err != nil {
		t.Fatal(err)
	}
	w := newWrap(t)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- RunWith(rctx, dir, RunOptions{Logger: log, WrapKeys: w, MetricsListen: ""}) }()
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		return <-done
	}
	defer func() { _ = stop() }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		left, err := PlainKeyFiles(dir)
		if err == nil && len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("plain key files after the start: %v %v", left, err)
		}
		select {
		case err := <-done:
			t.Fatalf("run: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	yml, err := os.ReadFile(filepath.Join(dir, "nebula", "current", "nebula.yml"))
	if err != nil || generation.KeyPath(yml) != filepath.Join(dir, "keys", "nebula.key.enc") {
		t.Fatalf("the key path of the generation: %q %v", generation.KeyPath(yml), err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	k, _ := newKeyFiles(filepath.Join(dir, "keys"), w)
	if got, err := k.read(credentialKeyFile); err != nil || !bytes.Equal(got, credPEM) {
		t.Fatalf("the credential key: %v", err)
	}
	if got, err := k.read(shareKeyFile); err != nil || got == nil {
		t.Fatalf("the new share key: %v", err)
	}
	// No private key in plain text in keys/ other than the keys of the signer (no signer process in this test).
	entries, _ := os.ReadDir(filepath.Join(dir, "keys"))
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, sealedExt) || strings.HasSuffix(n, ".crt") || strings.HasSuffix(n, ".pb") ||
			n == "node.key" || n == "vote.key" || strings.HasPrefix(n, "ca") {
			continue
		}
		t.Errorf("an unexpected file in keys/: %s", n)
	}
	// A copy of the data directory without the wrapping keys: no file of it has the credential key in plain (the
	// records of the credentials are sealed to it).
	blk, _ := pem.Decode(credPEM)
	if blk == nil || len(blk.Bytes) != 32 {
		t.Fatal("the credential key of server init")
	}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error { //nolint:errcheck
		if err == nil && !d.IsDir() {
			if raw, rerr := os.ReadFile(p); rerr == nil && bytes.Contains(raw, blk.Bytes) {
				t.Errorf("%s has the credential key in plain", p)
			}
		}
		return nil
	})
	// The next start without the wrapping keys: it stops, and it makes no key.
	err = RunWith(ctx, dir, RunOptions{Logger: log})
	if err == nil || !strings.Contains(err.Error(), "has no wrapping key") {
		t.Fatalf("a start without the wrapping keys: %v", err)
	}
	if left, _ := PlainKeyFiles(dir); len(left) > 0 {
		t.Errorf("plain key files after a start without the wrapping keys: %v", left)
	}
}

// TestKeyProtectionPlainWaiting (SR-2026-12-26b, S-581): while plain key files wait for the Nebula of the node (it
// refused the reload with the encrypted key), the server process reports none, not the protection of its wrapping keys.
func TestKeyProtectionPlainWaiting(t *testing.T) {
	rt := &runtime{files: &keyFiles{protection: signer.ProtectionHost}}
	if p := rt.ownProtection(); p != signer.ProtectionHost {
		t.Errorf("no file waits: %q", p)
	}
	rt.setPendingPlain([]string{"nebula.key"})
	if p := rt.ownProtection(); p != signer.ProtectionNone {
		t.Errorf("a plain file waits: %q", p)
	}
	rt.setPendingPlain(nil)
	if p := rt.ownProtection(); p != signer.ProtectionHost {
		t.Errorf("after the removal: %q", p)
	}
}

// TestKeyProtectionReportAfterRemoval (S-581): the removal of the waiting plain files asks for a version report at once.
func TestKeyProtectionReportAfterRemoval(t *testing.T) {
	rt := &runtime{files: &keyFiles{protection: signer.ProtectionHost}, reportNow: make(chan struct{}, 1)}
	rt.setPendingPlain([]string{"nebula.key"})
	select {
	case <-rt.reportNow:
		t.Error("a report while the files wait")
	default:
	}
	rt.setPendingPlain(nil)
	select {
	case <-rt.reportNow:
	default:
		t.Error("no report after the removal")
	}
}

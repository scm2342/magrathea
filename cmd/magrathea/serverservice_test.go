package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestServerServicePlan (plan 57 §4.2, step i): the processes of `magrathea service -server` have the arguments of the
// systemd units of Linux with the folders of the BSDs; the signer gets its wrapping key from a file; the server runs
// only with node.json, without stale-voter and with the signer socket; Nebula only with a configuration.
func TestServerServicePlan(t *testing.T) {
	needServerNode(t)
	p := bsdServerPaths
	if got := strings.Join(p.importArgs(), " "); got != "signer -dir /var/db/magrathea-signer -import "+
		"/var/db/magrathea-server/keys -import-only -owner _magrathea_signer -wrapping-key /var/db/magrathea-signer/wrapping-key" {
		t.Errorf("import: %s", got)
	}
	if got := strings.Join(p.signerArgs(), " "); got != "signer -dir /var/db/magrathea-signer -socket "+
		"/var/run/magrathea-signer/signer.sock -wrapping-key /var/db/magrathea-signer/wrapping-key" {
		t.Errorf("signer: %s", got)
	}
	if got := strings.Join(p.serverArgs("127.0.0.1:9464"), " "); got != "server run -dir /var/db/magrathea-server "+
		"-metrics-listen 127.0.0.1:9464 -signer-socket /var/run/magrathea-signer/signer.sock -backup-spool "+
		"/var/db/magrathea-backup -wrapping-key /var/db/magrathea-server-keys/server-key -nebula-wrapping-key "+
		"/var/db/magrathea-server-keys/nebula-key" {
		t.Errorf("server: %s", got)
	}
	args, env := p.nebulaArgs("off", true)
	if got := strings.Join(args, " "); got != "nebula -config /var/db/magrathea-server/nebula/current/nebula.yml "+
		"-firewall off -forward-other" || !slices.Equal(env, []string{"RUNTIME_DIRECTORY=/var/run/magrathea-server"}) {
		t.Errorf("nebula: %s %v", got, env)
	}
	if p.nebulaSocket() != "/var/run/magrathea-server/nebula.sock" {
		t.Errorf("the Nebula socket %s", p.nebulaSocket())
	}

	// The conditions of the units.
	base := t.TempDir()
	q := serverPaths{signerDir: filepath.Join(base, "signer"), serverDir: filepath.Join(base, "server"),
		backupDir: filepath.Join(base, "backup"), signerRun: filepath.Join(base, "run-signer"),
		serverRun: filepath.Join(base, "run-server"), serverKeysDir: filepath.Join(base, "server-keys")}
	for _, d := range []string{q.signerDir, q.serverDir, q.signerRun, filepath.Join(q.serverDir, "nebula", "current"),
		q.serverKeysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	touch := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if q.signerWanted() || q.serverWanted() || q.nebulaWanted() {
		t.Error("wanted without node.json and the configuration")
	}
	touch(filepath.Join(q.serverDir, "node.json"))
	if !q.signerWanted() {
		t.Error("the signer is not wanted with node.json (magrathea-signer.path)")
	}
	if q.serverWanted() {
		t.Error("the server without the signer socket")
	}
	touch(q.signerSocket())
	if !q.serverWanted() {
		t.Error("the server is not wanted")
	}
	touch(filepath.Join(q.serverDir, "stale-voter"))
	if q.serverWanted() {
		t.Error("the server of a stale voter")
	}
	touch(filepath.Join(q.serverDir, "nebula", "current", "nebula.yml"))
	if !q.nebulaWanted() {
		t.Error("Nebula is not wanted")
	}

	// The wrapping key: made once (32 bytes, 0600), kept; refused when the signer has key files without it.
	uid, gid := os.Getuid(), os.Getgid()
	if err := ensureWrappingKey(q, uid, gid); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(q.wrappingKey())
	fi, _ := os.Stat(q.wrappingKey())
	if err != nil || len(key) != 32 || (testplatform.UnixModes() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("the key: %d bytes, %v, %v", len(key), fi.Mode(), err)
	}
	if err := ensureWrappingKey(q, uid, gid); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(q.wrappingKey()); string(again) != string(key) {
		t.Error("a second key")
	}
	_ = os.Remove(q.wrappingKey())
	if err := os.MkdirAll(filepath.Join(q.signerDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	touch(filepath.Join(q.signerDir, "keys", "node.key"))
	if err := ensureWrappingKey(q, uid, gid); err == nil || !strings.Contains(err.Error(), "remove the node and join it again") {
		t.Errorf("a new key for existing key files: %v", err)
	}
	if exists(q.wrappingKey()) {
		t.Error("a key file after the refusal")
	}
	if err := os.WriteFile(q.wrappingKey(), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureWrappingKey(q, uid, gid); err == nil {
		t.Error("accepted a key of 5 bytes")
	}

	// ADR-0100: the two wrapping keys of the server process: made once (32 bytes, 0600), kept; refused when the server
	// process has encrypted key files without them.
	server, nebula := q.serverWrappingKeys()
	if err := ensureServerWrappingKeys(q, uid, gid); err != nil {
		t.Fatal(err)
	}
	sk, err1 := os.ReadFile(server)
	nk, err2 := os.ReadFile(nebula)
	fi, _ = os.Stat(server)
	if err1 != nil || err2 != nil || len(sk) != 32 || len(nk) != 32 || string(sk) == string(nk) ||
		(testplatform.UnixModes() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("the wrapping keys of the server: %v %v %v", fi.Mode(), err1, err2)
	}
	if err := ensureServerWrappingKeys(q, uid, gid); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(server); string(again) != string(sk) {
		t.Error("a second server key")
	}
	_ = os.Remove(nebula)
	if err := os.MkdirAll(filepath.Join(q.serverDir, "keys"), 0o750); err != nil {
		t.Fatal(err)
	}
	touch(filepath.Join(q.serverDir, "keys", "nebula.key.enc"))
	if err := ensureServerWrappingKeys(q, uid, gid); err == nil || !strings.Contains(err.Error(), "the keys of this node are lost") {
		t.Errorf("a new key for encrypted key files: %v", err)
	}
	if exists(nebula) {
		t.Error("a key file after the refusal")
	}
}

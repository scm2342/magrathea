package devservice

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/keystore"
)

// TestCheckBackend (plan 61 §8): a backend is a loopback address with a port; each other address is refused.
func TestCheckBackend(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:80", "127.1.2.3:8443", "[::1]:3000", "[::ffff:127.0.0.1]:22"} {
		if err := CheckBackend(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.0.1:80", "0.0.0.0:80", "[::]:80", "localhost:80", "127.0.0.1", "127.0.0.1:0",
		"127.0.0.1:70000", "[fe80::1%eth0]:80", "[fd00::1]:80", "192.168.1.1:443", ""} {
		if err := CheckBackend(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestReadBackends: the file of the local backends; a backend that CheckBackend refuses is left out. A port without a
// backend has none (S-432, SR-2026-12-19: no default).
func TestReadBackends(t *testing.T) {
	p := filepath.Join(t.TempDir(), BackendsFile)
	b, err := ReadBackends(p)
	if be, ok := b.Backend("gitlab", 443); err != nil || ok || be != "" {
		t.Fatalf("no file: %v %v", b, err)
	}
	if err := os.WriteFile(p, []byte(`{"gitlab": {"443": "127.0.0.1:8443", "22": "10.0.0.1:22"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err = ReadBackends(p); err != nil {
		t.Fatal(err)
	}
	be443, _ := b.Backend("gitlab", 443)
	_, ok22 := b.Backend("gitlab", 22)
	_, ok80 := b.Backend("wiki", 80)
	if be443 != "127.0.0.1:8443" || ok22 || ok80 {
		t.Errorf("backends %v", b)
	}
}

// TestKeys: a key is made once and then read again; encrypted with services-key, the file does not open with another
// wrapping key. Prune deletes the key of an identity that left the bundle only after KeysGrace.
func TestKeys(t *testing.T) {
	dir := t.TempDir()
	ks, err := keystore.New(dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	k := &Keys{Dir: dir, Store: ks}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	pub, made, err := k.public(id)
	if err != nil || !made || len(pub) != 32 {
		t.Fatalf("a new key: %v %v", made, err)
	}
	again, made, err := k.public(id)
	if err != nil || made || string(again) != string(pub) {
		t.Fatalf("the key again: %v %v", made, err)
	}
	if _, err := os.Stat(filepath.Join(dir, id+KeyExt+SealedExt)); err != nil {
		t.Fatalf("no encrypted key file: %v", err)
	}
	other, _ := keystore.New(dir, append(make([]byte, 31), 1))
	if _, err := other.Read(id + KeyExt + SealedExt); err == nil {
		t.Error("the key opens with another wrapping key")
	}
	if _, err := k.signingPublic(id); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if gone, err := k.Prune(map[string]bool{}, now); err != nil || len(gone) != 0 {
		t.Fatalf("the first prune: %v %v", gone, err)
	}
	if gone, err := k.Prune(map[string]bool{}, now.Add(KeysGrace+time.Minute)); err != nil || len(gone) != 1 {
		t.Fatalf("the prune after the grace: %v %v", gone, err)
	}
	if _, err := k.Read(id); !os.IsNotExist(err) {
		t.Errorf("the key after the prune: %v", err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, id+"*")); len(files) != 0 {
		t.Errorf("files of the identity after the prune: %v", files)
	}
}

// TestFilesMakesNoKey (S-464): the files of a generation make no key for a new identity; the step makes it. Before, each
// new identity got two keys.
func TestFilesMakesNoKey(t *testing.T) {
	dir := t.TempDir()
	ks, err := keystore.New(dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	b := &apiv1.ConfigBundle{Services: []*apiv1.ServiceConfig{{IdentityId: id, Name: "app"}}}
	Files(b, FileOptions{Keys: &Keys{Dir: dir, Store: ks}, Cert: func(string) []byte { return nil },
		Warn: func(_ string, err error) { t.Error(err) }})
	if files, _ := filepath.Glob(filepath.Join(dir, id+"*")); len(files) != 0 {
		t.Errorf("the files made a key: %v", files)
	}
}

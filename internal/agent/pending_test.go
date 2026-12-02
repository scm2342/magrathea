package agent

import (
	"path/filepath"
	"testing"
	"time"
)

// TestPendingOwner (S-52): the access request of a user of the socket is not shown to, continued by or ended by
// another user; without a socket (Android, `magrathea join`), each run sees it.
func TestPendingOwner(t *testing.T) {
	dir := t.TempDir()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet})
	alice, bob := "1000", "1001"
	a.onboardOwner.Store(&alice)
	if err := a.savePendingAccess(PendingAccess{RequestID: "req_1", Code: "4711",
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	env := a.OnboardEnv("linux", nil, nil)
	if p, ok := env.Pending(); !ok || p.Code != "4711" {
		t.Fatalf("the owner: %+v %v", p, ok)
	}
	a.onboardOwner.Store(&bob)
	if _, ok := env.Pending(); ok {
		t.Error("another user sees the request")
	}
	env.Abandon()
	if _, ok := a.Pending(); !ok {
		t.Error("another user ended the request")
	}
	a.onboardOwner.Store(nil)
	if _, ok := env.Pending(); !ok {
		t.Error("no socket: the request is not seen")
	}
	a.onboardOwner.Store(&alice)
	env.Abandon()
	if _, ok := a.Pending(); ok {
		t.Error("the owner could not end the request")
	}
}

type protectedKeys struct{ Keys }

func (protectedKeys) KeyProtection() string { return "keystore" }

// TestKeyProtectionOfKeyStore (S-66): a key store that says its protection (the Android Keystore) is reported as
// such, not as plain files.
func TestKeyProtectionOfKeyStore(t *testing.T) {
	if got := keyProtection(protectedKeys{}, t.TempDir()); got != "keystore" {
		t.Errorf("got %q", got)
	}
}

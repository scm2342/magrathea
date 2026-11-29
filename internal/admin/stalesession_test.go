package admin

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestStaleSession (a bug of release 0.16): one session file of the user for all devices; the session of another
// device blocked all requests with a bare 401, also whoami and logout. Now the client does not use a session of
// another device; the server treats a session that it can not use as no session (a procedure that needs one gives
// the reason); logout removes the local session also when the server refuses it.
func TestStaleSession(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	nd, err := alice.PrepareAddDevice(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	text, err := nd.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second := joinWith(t, text, "alice-2", "alice")
	// The client: a session of another device is not used.
	if second.UseSession(alice.Session) {
		t.Error("the client uses the session of another device")
	}
	if second.Session != nil {
		t.Fatal("the session of another device is set")
	}
	// The server (an older client sends it): whoami operates without the session; a procedure that needs a session
	// says why.
	second.Session = alice.Session
	who, err := second.WhoAmI(ctx)
	if err != nil {
		t.Fatalf("whoami with the session of another device: %v", err)
	}
	if who.GetSession() != nil {
		t.Error("whoami has the session of another device")
	}
	if _, err := second.Devices(ctx); err == nil || !strings.Contains(err.Error(), "not valid on this device") {
		t.Errorf("a procedure that needs a session: %v", err)
	}
	// logout: the local session goes, also when the server refuses the revocation.
	_ = second.Logout(ctx)
	if second.Session != nil {
		t.Error("logout kept the session")
	}
	// The own session of the device is used.
	if !alice.UseSession(alice.Session) {
		t.Error("the client does not use the session of its own device")
	}
}

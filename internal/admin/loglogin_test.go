package admin

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/servernode"
)

// lockedBuffer is a log buffer for more goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestNoLoginsInTheLog (F36 of the security review): the operational log of a node does not contain the login that
// a device typed (a user can type the password into the field of the login); a known user is its user ID.
func TestNoLoginsInTheLog(t *testing.T) {
	var logs lockedBuffer
	first := ownerNodeOpts(t, nil, func(o *servernode.RunOptions) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	c := newClient(t, alice.dev.(*Direct).Agent, "alice")
	for _, login := range []string{"hunter2secretpassword", "alice"} {
		if err := c.Login(ctx, login, "wrong password", "000000", ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("%s: %v", login, err)
		}
	}
	text := logs.String()
	if strings.Contains(text, "hunter2secretpassword") {
		t.Errorf("the typed login is in the log:\n%s", text)
	}
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "login") && strings.Contains(l, "=alice") {
			t.Errorf("a login name in the log: %s", l)
		}
	}
	if !strings.Contains(text, "login failed") {
		t.Error("no log of the failed logins")
	}
}

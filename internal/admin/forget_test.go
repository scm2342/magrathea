package admin

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// forgetDevice is a Device that only answers Identity and Forget.
type forgetDevice struct {
	Device
	deleted bool
}

func (d *forgetDevice) Identity(context.Context) (string, string, string, error) {
	return "dev_1", "net_1", "alice", nil
}

func (d *forgetDevice) Forget(context.Context, string, bool) (*localv1.ForgetResponse, error) {
	return &localv1.ForgetResponse{Deleted: d.deleted}, nil
}

// TestForgetSession (S-76, SR-2026-12-03): after "forget" deleted the state, the client drops its session and deletes
// the session file of its user; a forget that did not delete keeps them.
func TestForgetSession(t *testing.T) {
	f := filepath.Join(t.TempDir(), "session.pb")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dev := &forgetDevice{}
	c, err := New(context.Background(), dev)
	if err != nil {
		t.Fatal(err)
	}
	c.SessionFile, c.Session = f, &signv1.Signed{}
	if _, err := c.Forget(context.Background(), "home", false); err != nil || c.Session == nil {
		t.Fatalf("a forget without the deletion: %v, session %v", err, c.Session)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("the session file after a forget without the deletion")
	}
	dev.deleted = true
	if _, err := c.Forget(context.Background(), "home", true); err != nil || c.Session != nil {
		t.Fatalf("after the deletion: %v, session %v", err, c.Session)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Errorf("the session file after the deletion: %v", err)
	}
}

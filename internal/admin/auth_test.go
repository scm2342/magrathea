package admin

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestMain(m *testing.M) {
	apiclient.DialTimeout = 200 * time.Millisecond
	os.Exit(m.Run())
}

// owner starts a node, joins the owner's device and returns a client for the operating-system user alice.
func owner(t *testing.T) *Client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	res, err := servernode.Init(context.Background(), servernode.InitOptions{Dir: dir, Logger: quiet,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- servernode.Run(ctx, dir, quiet) }()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	adir := t.TempDir()
	a := agent.New(agent.Options{Dir: adir, NebulaSocket: filepath.Join(adir, "neb.sock"), Log: quiet})
	if _, err := a.Join(context.Background(), res.JoinText, "laptop", "linux", func(agent.Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	return New(a, "alice")
}

func code(seed []byte, offset int) string {
	return credential.TOTPCode(seed, uint64(int(credential.TOTPStep(time.Now()))+offset))
}

func TestCredentialsAndSessions(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	const password = "correct horse battery staple"
	seed, _ := credential.NewTOTPSeed(rand.Reader)

	if err := c.Login(ctx, "alice", password, code(seed, 0), ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("login without credentials: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: seed, TOTPCode: "000000"}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("setup with a wrong confirmation code: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: []byte("x")}); err == nil {
		t.Fatal("setup without a confirmation accepted")
	}
	codes, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: seed, TOTPCode: code(seed, 0), NewRecoveryCodes: true})
	if err != nil || len(codes) != 10 {
		t.Fatalf("setup: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: "another long password"}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("change without a session: %v", err)
	}
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		_, err := s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		return err
	}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("admin without a session: %v", err)
	}

	for name, args := range map[string][3]string{
		"wrong password":   {"wrong password!!", code(seed, 0), ""},
		"wrong code":       {password, "123456", ""},
		"no second factor": {password, "", ""},
	} {
		if err := c.Login(ctx, "alice", args[0], args[1], args[2]); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := c.Login(ctx, "alice", password, code(seed, 0), ""); err != nil {
		t.Fatalf("login: %v", err)
	}
	session := c.Session
	who, err := c.WhoAmI(ctx)
	if err != nil || who.GetSession() == nil || who.GetSession().GetOsUser() != "alice" {
		t.Fatalf("whoami: %+v %v", who, err)
	}
	// The same code a second time: replay (plans/13).
	other := New(c.a, "alice")
	if err := other.Login(ctx, "alice", password, code(seed, 0), ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("TOTP replay: %v", err)
	}
	// The session for another operating-system user on the same device: refused.
	mallory := New(c.a, "mallory")
	mallory.Session = session
	if _, err := mallory.WhoAmI(ctx); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("session of another os user: %v", err)
	}
	// A change with the step-up of the login.
	if _, err := c.SetCredentials(ctx, Credentials{Password: "another long password"}); err != nil {
		t.Fatalf("password change with the step-up: %v", err)
	}
	if err := c.StepUp(ctx, "another long password", code(seed, 1)); err != nil {
		t.Errorf("step-up: %v", err)
	}
	// Recovery codes work once.
	r := New(c.a, "alice")
	if err := r.Login(ctx, "alice", "another long password", "", codes[0]); err != nil {
		t.Fatalf("recovery login: %v", err)
	}
	if err := New(c.a, "alice").Login(ctx, "alice", "another long password", "", codes[0]); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("second use of a recovery code: %v", err)
	}
	// Logout revokes the session on the server.
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	c.Session = session
	if _, err := c.WhoAmI(ctx); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("revoked session: %v", err)
	}
}

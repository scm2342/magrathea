package gui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// authNode is a server node with only WhoAmI and Login; it refuses each session.
type authNode struct {
	apiv1connect.UnimplementedAuthServiceHandler
	mu       sync.Mutex
	sessions []string // the session header of each call ("" none)
}

func (n *authNode) note(h http.Header) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := h.Get("X-Magrathea-Session")
	n.sessions = append(n.sessions, s)
	return s != ""
}

func (n *authNode) WhoAmI(_ context.Context, r *connect.Request[apiv1.WhoAmIRequest]) (*connect.Response[apiv1.WhoAmIResponse], error) {
	if n.note(r.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("session refused"))
	}
	return connect.NewResponse(&apiv1.WhoAmIResponse{Login: "alice"}), nil
}

func (n *authNode) Login(_ context.Context, r *connect.Request[apiv1.LoginRequest]) (*connect.Response[apiv1.LoginResponse], error) {
	n.note(r.Header())
	return connect.NewResponse(&apiv1.LoginResponse{Session: &signv1.Signed{Body: []byte("new")}}), nil
}

// nodeDevice is an admin.Device that calls the test node (only Identity and Call).
type nodeDevice struct {
	admin.Device
	url string
}

func (d nodeDevice) Identity(context.Context) (string, string, string, error) {
	return "dev_1", "net_1", "alice", nil
}

func (d nodeDevice) Call(_ context.Context, session string, fn func(h *http.Client, base string) error) error {
	return fn(&http.Client{Transport: sessionHeader{session}}, d.url)
}

type sessionHeader struct{ s string }

func (t sessionHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.s != "" {
		r = r.Clone(r.Context())
		r.Header.Set("X-Magrathea-Session", t.s)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// TestAdminBackend (plan 46 §5.1): the adapter of the web GUI for admin.Client: a login drops the old session, and
// WhoAmI asks again without a session that the node refuses.
func TestAdminBackend(t *testing.T) {
	node := &authNode{}
	_, h := apiv1connect.NewAuthServiceHandler(node)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	c, err := admin.New(ctx, nodeDevice{url: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.Session = &signv1.Signed{Body: []byte("old")}
	b := AdminBackend(c)
	who, err := b.WhoAmI(ctx)
	if err != nil || who.GetLogin() != "alice" || c.Session != nil {
		t.Fatalf("WhoAmI: %v %v, session %v", who, err, c.Session)
	}
	if len(node.sessions) != 2 || node.sessions[0] == "" || node.sessions[1] != "" {
		t.Fatalf("the sessions of the calls: %q", node.sessions)
	}
	c.Session = &signv1.Signed{Body: []byte("old")}
	if err := b.Login(ctx, "alice", "pw", "123456", ""); err != nil {
		t.Fatal(err)
	}
	if node.sessions[2] != "" || string(c.Session.GetBody()) != "new" {
		t.Errorf("the login: header %q, session %v", node.sessions[2], c.Session)
	}
}

package gui

import (
	"errors"
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/errtext"
)

// TestDeviceWithoutServerNode (plan 67 B3, GUI-02, GUI-03; the target R1): when no server node answers, the page
// "This device" shows the local state in 500 ms, and a local action does not wait for the calls of the server nodes.
func TestDeviceWithoutServerNode(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.whoBlock = make(chan struct{})
	defer close(e.f.whoBlock)
	start := time.Now()
	body := e.req("GET", "/device", nil, nil).Body.String()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the page took %v", d)
	}
	for _, want := range []string{"laptop", "No server node answered yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	// A second load while the first WhoAmI still waits: no second call, no wait.
	start = time.Now()
	e.req("GET", "/device", nil, nil)
	// A local action while a server call holds the lock.
	e.req("POST", "/device/connection", url.Values{"connected": {"off"}}, nil)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the second load and the local action took %v", d)
	}
	if len(e.f.connected) != 1 {
		t.Fatalf("SetConnected calls: %v", e.f.connected)
	}
}

// TestPageDeadline (plan 67 B3, the target R3): all calls of one page have one deadline; a page of the server nodes
// ends with an error in that time when no server node answers.
func TestPageDeadline(t *testing.T) {
	e := newEnvWith(t, func(o *Options) { o.PageTimeout = 300 * time.Millisecond })
	e.login()
	e.f.whoBlock = make(chan struct{})
	defer close(e.f.whoBlock)
	start := time.Now()
	e.req("GET", "/devices", nil, nil)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the page took %v", d)
	}
}

// TestLoadErrorText (plan 67 B8, GUI-11): the errors of a page load have the text of errtext; when no server node
// answers, the page says it one time, not once for each call.
func TestLoadErrorText(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.downErr = connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:443: connection refused"))
	body := html.UnescapeString(e.req("GET", "/devices", nil, nil).Body.String())
	if n := strings.Count(body, errtext.NoServer); n != 1 {
		t.Errorf("the page has the text %d times", n)
	}
	if strings.Contains(body, "unavailable: dial") && !strings.Contains(body, "details: unavailable: dial") {
		t.Error("the raw error is on the page")
	}
	e.f.downErr = connect.NewError(connect.CodePermissionDenied, errors.New("the role admin is necessary"))
	body = html.UnescapeString(e.req("GET", "/devices", nil, nil).Body.String())
	if !strings.Contains(body, "devices: the role admin is necessary. Your roles do not permit this: ask an owner") {
		t.Error("no next step for a missing role")
	}
}

// TestWaitingNotice (DOCS-FLOWS-01, plan 67 B11): the page of this device shows the notice of a waiting device with
// its verification code.
func TestWaitingNotice(t *testing.T) {
	e := newEnv(t)
	e.f.status = func(st *localv1.GetStatusResponse) { st.DeviceState, st.VerificationCode = "quarantined", "ABCD-EFGH" }
	e.login()
	b := e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(b, "This device waits for the approval of your admin. Tell your admin the verification code "+
		"ABCD-EFGH.") {
		t.Errorf("device page:\n%s", b)
	}
}

// TestInvitationsFingerprint (DOCS-FLOWS-02, plan 67 B11): the page Invitations shows the fingerprint of the network in
// groups of 4, which the admin gives with an invitation.
func TestInvitationsFingerprint(t *testing.T) {
	e := newEnv(t)
	e.f.status = func(st *localv1.GetStatusResponse) { st.NetworkFingerprint = "00112233445566778899aabbccddeeff" }
	e.login()
	e.f.session = true
	b := e.req("GET", "/invitations", nil, nil).Body.String()
	if !strings.Contains(b, "0011 2233 4455 6677 8899 aabb ccdd eeff") {
		t.Errorf("invitations page:\n%s", b)
	}
}

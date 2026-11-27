package gui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
)

type fake struct {
	mu       sync.Mutex
	now      func() time.Time
	session  bool
	stepUp   time.Time
	risk     apiv1.RiskClass
	calls    []string
	stepErr  error
	loginErr error
	roles    []string // default owner
	ops      []*raftv1.Operation
	proposed bool // Submit gives a ProposedError (four-eyes)
	decided  bool // alice approved chg_1 already
	policy   string
}

func (f *fake) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fake) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (f *fake) WhoAmI(context.Context) (*apiv1.WhoAmIResponse, error) {
	roles := f.roles
	if roles == nil {
		roles = []string{"owner"}
	}
	w := &apiv1.WhoAmIResponse{UserId: "usr_alice", Login: "alice", Roles: roles, HasCredentials: true, NetworkName: "home"}
	if !f.session {
		return w, connect.NewError(connect.CodeUnauthenticated, errors.New("no session"))
	}
	w.Session = &signv1.Session{ExpiresMs: f.now().Add(time.Hour).UnixMilli(), StepUpUntilMs: f.stepUp.UnixMilli()}
	return w, nil
}

func (f *fake) Login(_ context.Context, login, password, code, recovery string) error {
	f.record("login " + login + " " + password + " " + code + " " + recovery)
	if f.loginErr != nil {
		return f.loginErr
	}
	f.session = true
	return nil
}

func (f *fake) StepUp(_ context.Context, password, code string) error {
	f.record("stepup " + password + " " + code)
	if f.stepErr != nil {
		return f.stepErr
	}
	f.stepUp = f.now().Add(10 * time.Minute)
	return nil
}

func (f *fake) LocalStatus(context.Context) (*localv1.GetStatusResponse, error) {
	return &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home", DeviceState: "active",
		NebulaRunning: true, Tunnels: []*localv1.LocalTunnel{{Name: "n1", OverlayAddresses: []string{"10.87.0.1"}}},
		Exit: &localv1.LocalExit{Mode: "optional", ExitNodes: []string{"gw"}, Reason: "not selected"}}, nil
}

func (f *fake) SetExit(_ context.Context, sel string) (*localv1.LocalExit, error) {
	f.record("exit " + sel)
	return &localv1.LocalExit{}, nil
}

func (f *fake) PrepareAddDevice(context.Context, time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	f.record("prepare")
	return &apiv1.Effects{RiskClass: f.risk, ChangedHosts: []string{"laptop"}}, "auto", func(context.Context) (string, error) {
		f.record("create")
		return "MGJ1:TESTJOINTEXT", nil
	}, nil
}

// env is a GUI with a fake backend; host is the Host header of the requests.
type env struct {
	t      *testing.T
	s      *Server
	f      *fake
	h      http.Handler
	host   string
	cookie *http.Cookie
	now    time.Time
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	e.f = &fake{now: func() time.Time { return e.now }, risk: apiv1.RiskClass_RISK_CLASS_LOW}
	s, err := New(e.f, Options{Now: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		t.Cleanup(func() { l.Close() })
	}
	e.s, e.h = s, s.Handler()
	u, _ := url.Parse(s.URL())
	e.host = u.Host
	return e
}

func (e *env) secret() string {
	u, _ := url.Parse(e.s.URL())
	return u.Fragment
}

func (e *env) req(method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Host = e.host
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://"+e.host)
	}
	if e.cookie != nil {
		r.AddCookie(e.cookie)
	}
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) login() {
	e.t.Helper()
	w := e.req("POST", "/auth", url.Values{"secret": {e.secret()}}, nil)
	if w.Code != http.StatusNoContent {
		e.t.Fatalf("auth: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			e.cookie = c
		}
	}
	if e.cookie == nil {
		e.t.Fatal("no cookie")
	}
}

func TestSecretIsSingleUseAndShortLived(t *testing.T) {
	e := newEnv(t)
	if !strings.HasPrefix(e.s.URL(), "http://localhost:") {
		t.Fatalf("URL %s", e.s.URL())
	}
	sec := e.secret()
	if w := e.req("POST", "/auth", url.Values{"secret": {"wrong"}}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("wrong secret: %d", w.Code)
	}
	e.login()
	c := e.cookie
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	e.cookie = nil
	if w := e.req("POST", "/auth", url.Values{"secret": {sec}}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("second use of the secret: %d", w.Code)
	}

	e2 := newEnv(t)
	e2.now = e2.now.Add(61 * time.Second)
	if w := e2.req("POST", "/auth", url.Values{"secret": {e2.secret()}}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("secret after 61 s: %d", w.Code)
	}
}

func TestWithoutCookie(t *testing.T) {
	e := newEnv(t)
	w := e.req("GET", "/", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="start"`) {
		t.Fatalf("start page: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/device", "/login", "/review/x"} {
		if w := e.req("GET", p, nil, nil); w.Code != http.StatusForbidden {
			t.Errorf("GET %s without cookie: %d", p, w.Code)
		}
	}
	if w := e.req("POST", "/exit", url.Values{"selection": {"off"}}, nil); w.Code != http.StatusForbidden || e.f.called("exit") {
		t.Errorf("POST without cookie: %d", w.Code)
	}
	e.cookie = &http.Cookie{Name: cookieName, Value: "guessed"}
	if w := e.req("GET", "/device", nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("a wrong cookie: %d", w.Code)
	}
	if w := e.req("GET", "/static/gui.js", nil, nil); w.Code != http.StatusOK {
		t.Errorf("the script of the start page: %d", w.Code)
	}
}

func TestHostOriginAndHeaders(t *testing.T) {
	e := newEnv(t)
	e.login()
	_, port, _ := net.SplitHostPort(e.host)
	for _, h := range []string{"127.0.0.1:" + port, "[::1]:" + port} {
		e.host = h
		if w := e.req("GET", "/device", nil, nil); w.Code != http.StatusOK {
			t.Errorf("host %s: %d", h, w.Code)
		}
	}
	e.host = "evil.example:" + port // DNS rebinding
	if w := e.req("GET", "/device", nil, nil); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("rebinding host: %d", w.Code)
	}
	e.host = "localhost:" + port
	for _, o := range []string{"", "http://evil.example", "http://localhost:1"} {
		if w := e.req("POST", "/exit", url.Values{"selection": {"off"}}, map[string]string{"Origin": o}); w.Code != http.StatusForbidden {
			t.Errorf("origin %q: %d", o, w.Code)
		}
	}
	if e.f.called("exit") {
		t.Fatal("a POST with a wrong origin reached the backend")
	}
	w := e.req("GET", "/device", nil, nil)
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP without %q: %s", want, csp)
		}
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers: %v", w.Header())
	}
	if strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), " style=") {
		t.Error("inline script or style in the page")
	}
}

func TestDevicePageAndExit(t *testing.T) {
	e := newEnv(t)
	e.login()
	w := e.req("GET", "/device", nil, nil)
	b := w.Body.String()
	for _, want := range []string{"laptop", "dev_1", "n1", "10.87.0.1", `<option value="gw"`, `<option value="off"`, "Log in"} {
		if !strings.Contains(b, want) {
			t.Errorf("device page without %q", want)
		}
	}
	w = e.req("GET", "/device", nil, map[string]string{"X-Magrathea-Part": "main"})
	if strings.Contains(w.Body.String(), "<html") || !strings.Contains(w.Body.String(), "laptop") {
		t.Error("the main part has the layout, or not the data")
	}
	w = e.req("POST", "/exit", url.Values{"selection": {"gw"}}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("exit gw") {
		t.Fatalf("exit: %d %v", w.Code, e.f.calls)
	}
}

func TestLogin(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.loginErr = errors.New("wrong password or code")
	w := e.req("POST", "/login", url.Values{"password": {"pw"}, "code": {"123456"}, "next": {"//evil.example"}}, nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "wrong password or code") {
		t.Fatalf("failed login: %d", w.Code)
	}
	e.f.loginErr = nil
	w = e.req("POST", "/login", url.Values{"password": {"pw"}, "code": {"123456"}, "next": {"//evil.example"}}, nil)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/device") {
		t.Fatalf("login: %d %s (no open redirect)", w.Code, w.Header().Get("Location"))
	}
	if !e.f.called("login alice pw 123456 ") {
		t.Fatalf("calls %v", e.f.calls)
	}
	w = e.req("POST", "/login", url.Values{"password": {"pw"}, "code": {"rec-code"}, "recovery": {"1"}}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("login alice pw  rec-code") {
		t.Fatalf("recovery login: %d %v", w.Code, e.f.calls)
	}
}

func TestAddDevice(t *testing.T) {
	e := newEnv(t)
	e.login()
	w := e.req("POST", "/add-device", url.Values{}, nil)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") || e.f.called("prepare") {
		t.Fatalf("add device without a session: %d %s", w.Code, w.Header().Get("Location"))
	}
	e.f.session = true
	w = e.req("POST", "/add-device", url.Values{}, nil)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/review/") {
		t.Fatalf("add device: %d %s", w.Code, loc)
	}
	w = e.req("GET", loc, nil, nil)
	if b := w.Body.String(); !strings.Contains(b, "risk low") || strings.Contains(b, `name="password"`) || e.f.called("create") {
		t.Fatalf("review: %s", b)
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("create") || e.f.called("stepup") {
		t.Fatalf("apply: %d %v", w.Code, e.f.calls)
	}
	w = e.req("GET", loc, nil, nil)
	if b := w.Body.String(); !strings.Contains(b, "<svg") || !strings.Contains(b, "MGJ1:TESTJOINTEXT") {
		t.Fatal("no QR code or join text")
	}
	w = e.req("GET", loc+"/join", nil, nil)
	if w.Body.String() != "MGJ1:TESTJOINTEXT\n" || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("join file: %q", w.Body)
	}
	if w := e.req("POST", loc, url.Values{"action": {"apply"}}, nil); strings.Count(strings.Join(e.f.calls, ","), "create") != 1 || w.Code != http.StatusSeeOther {
		t.Fatal("a second apply of the same review")
	}
}

func TestReviewStepUpAndCancel(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.risk = true, apiv1.RiskClass_RISK_CLASS_MEDIUM
	loc := e.req("POST", "/add-device", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, `name="password"`) || !strings.Contains(b, "risk medium") {
		t.Fatal("no step-up form for a medium change")
	}
	e.f.stepErr = errors.New("wrong code")
	w := e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"000000"}}, nil)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "wrong code") || e.f.called("create") {
		t.Fatalf("failed step-up: %d %v", w.Code, e.f.calls)
	}
	e.f.stepErr = nil
	w = e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("stepup pw 123456") || !e.f.called("create") {
		t.Fatalf("step-up and apply: %d %v", w.Code, e.f.calls)
	}

	e.f.calls = nil
	loc = e.req("POST", "/add-device", url.Values{}, nil).Header().Get("Location")
	w = e.req("POST", loc, url.Values{"action": {"cancel"}}, nil)
	if w.Code != http.StatusSeeOther || e.f.called("create") {
		t.Fatalf("cancel: %d %v", w.Code, e.f.calls)
	}
	if w := e.req("GET", loc, nil, nil); !strings.HasPrefix(w.Header().Get("Location"), "/device") {
		t.Fatal("the review is still there after the cancel")
	}

	loc = e.req("POST", "/add-device", url.Values{}, nil).Header().Get("Location")
	e.now = e.now.Add(reviewLife + time.Minute)
	if w := e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"1"}}, nil); e.f.called("create") || w.Code != http.StatusSeeOther {
		t.Fatal("an old review was applied")
	}
}

func TestIdleStop(t *testing.T) {
	s, err := New(&fake{now: time.Now}, Options{IdleStop: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), ls) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the GUI did not stop when it was idle")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{"/device": "/device", "//evil": "/device", "http://evil": "/device",
		"/\\evil": "/device", "": "/device", "/review/abc": "/review/abc"} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func (f *fake) Hosts(context.Context) ([]*apiv1.Device, error) {
	return []*apiv1.Device{
		{Id: "dev_laptop", Name: "laptop", Owner: "alice", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: "10.87.0.16",
			OperationalNotAfterMs: f.now().Add(48 * time.Hour).UnixMilli()},
		{Id: "dev_phone", Name: "phone", Owner: "bob", State: apiv1.DeviceState_DEVICE_STATE_PENDING, VerificationCode: "4711",
			Groups: []string{"dev"}},
		{Id: "nod_n1", Name: "n1", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, ServerNode: true, Groups: []string{"mg:node", "db"},
			OperationalNotAfterMs: f.now().Add(2 * time.Hour).UnixMilli()},
	}, nil
}

func (f *fake) Users(context.Context) ([]*apiv1.User, error) {
	return []*apiv1.User{{Id: "usr_alice", Login: "alice", State: "active", Roles: []string{"owner"}},
		{Id: "usr_bob", Login: "bob", State: "active"}}, nil
}

func (f *fake) Groups(context.Context) ([]*apiv1.Group, error) {
	return []*apiv1.Group{{Id: "grp_dev", Name: "dev", Users: []string{"alice"}, Devices: []string{"phone"}, MemberCount: 2},
		{Id: "grp_db", Name: "db"}}, nil
}

func (f *fake) AuditEvents(context.Context, time.Time) ([]*apiv1.AuditEvent, error) {
	return []*apiv1.AuditEvent{{TimeMs: f.now().Add(-time.Hour).UnixMilli(), Action: "device.enroll", Actor: "alice", Target: "laptop"},
		{TimeMs: f.now().Add(-time.Minute).UnixMilli(), Action: "alert.login_failed", Actor: "bob"}}, nil
}

func (f *fake) ChangeSets(context.Context, apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error) {
	body, _ := proto.Marshal(&raftv1.ChangeSet{Id: "chg_1", AuthorUserId: "usr_bob", Origin: "claude",
		ExpiresMs:  f.now().Add(time.Hour).UnixMilli(),
		Operations: []*raftv1.Operation{admin.Op(&raftv1.SetDeviceState{DeviceId: "dev_laptop", State: "revoked"})}})
	g := &apiv1.GetChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED,
		ChangeSet: &signv1.Signed{Body: body},
		Effects:   &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_HIGH, ChangedHosts: []string{"laptop"}}}
	if f.decided {
		ap, _ := proto.Marshal(&raftv1.Approval{UserId: "usr_alice", Decision: raftv1.Approval_DECISION_APPROVE})
		g.Approvals = []*signv1.Signed{{Body: ap}}
	}
	return []*apiv1.GetChangeSetResponse{g}, nil
}

func (f *fake) Policy(context.Context) (*apiv1.GetPolicyResponse, error) {
	if f.policy == "" {
		f.policy = "allow from user:alice to any\n"
	}
	return &apiv1.GetPolicyResponse{Revision: 7, Text: f.policy}, nil
}

func (f *fake) Decide(_ context.Context, id string, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	f.record(fmt.Sprintf("decide %s %v", id, approve))
	if !approve {
		return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED}, nil
	}
	return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED, Revision: 43}, nil
}

func (f *fake) JoinTexts(context.Context, *admin.Decoded) map[string]string { return nil }

type fakePending struct{ f *fake }

func (p fakePending) Submit(context.Context) (uint64, error) {
	p.f.record("submit")
	if p.f.proposed {
		return 0, &admin.ProposedError{ID: "chg_1"}
	}
	return 42, nil
}

func (f *fake) Prepare(_ context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error) {
	f.mu.Lock()
	f.ops = append(f.ops, ops...)
	f.mu.Unlock()
	f.record("prepare-ops")
	if t := ops[0].GetSetPolicy().GetText(); strings.Contains(t, "SYNTAX") {
		return nil, nil, errors.New("line 2: unknown word SYNTAX")
	}
	return &apiv1.Effects{RiskClass: f.risk}, fakePending{f}, nil
}

func (f *fake) lastOp() *raftv1.Operation {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.ops) == 0 {
		return nil
	}
	return f.ops[len(f.ops)-1]
}

// apply confirms the review that the redirect of a POST shows, and returns the notice of the result.
func (e *env) apply(w *httptest.ResponseRecorder) string {
	e.t.Helper()
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/review/") {
		e.t.Fatalf("no review: %d %s", w.Code, loc)
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	u, _ := url.Parse(w.Header().Get("Location"))
	return u.Query().Get("notice")
}

func TestAdminPagesNeedLoginAndRole(t *testing.T) {
	e := newEnv(t)
	e.login()
	if w := e.req("GET", "/devices", nil, nil); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login?next=/devices") {
		t.Fatalf("without a session: %d %s", w.Code, w.Header().Get("Location"))
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(b, `href="/devices"`) {
		t.Fatal("the admin tabs without a session")
	}
	e.f.session, e.f.roles = true, []string{}
	if w := e.req("GET", "/users", nil, nil); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/device") {
		t.Fatalf("without a role: %d", w.Code)
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(b, `href="/users"`) {
		t.Fatal("the admin tabs without a role")
	}
	e.f.roles = []string{"viewer"}
	for _, p := range []string{"/devices", "/users", "/groups", "/certificates", "/audit"} {
		w := e.req("GET", p, nil, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", p, w.Code)
		}
		if b := w.Body.String(); !strings.Contains(b, `href="/audit"`) || !strings.Contains(b, "1 pending device") ||
			!strings.Contains(b, "1 proposal waits for you") {
			t.Errorf("%s: tabs or badge missing", p)
		}
	}
	b := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{"laptop", "phone", "4711", "server node", "/devices/dev_phone/approve", "/devices/nod_n1/groups",
		`value="db"`} {
		if !strings.Contains(b, want) {
			t.Errorf("devices without %q", want)
		}
	}
	if strings.Contains(b, "/devices/dev_laptop/approve") || strings.Contains(b, "/devices/nod_n1/revoke") {
		t.Error("an action that does not apply to the row")
	}
	b = e.req("GET", "/certificates", nil, nil).Body.String()
	if strings.Index(b, ">n1<") > strings.Index(b, ">laptop<") || strings.Index(b, ">laptop<") > strings.Index(b, ">phone<") {
		t.Error("certificates: not the earliest end first, without a certificate last")
	}
	if b := e.req("GET", "/audit", nil, nil).Body.String(); !strings.Contains(b, "alert.login_failed") || !strings.Contains(b, `class="error"`) {
		t.Error("audit: the alert is not marked")
	}
	b = e.req("GET", "/devices?q=phon", nil, nil).Body.String()
	if !strings.Contains(b, ">phone<") || strings.Contains(b, ">laptop<") {
		t.Error("the filter")
	}
	if b := e.req("GET", "/devices", nil, map[string]string{"X-Magrathea-Part": "main"}).Body.String(); strings.Contains(b, "<nav>") || !strings.Contains(b, "phone") {
		t.Error("the main part of a list")
	}
}

func TestDeviceActions(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	w := e.req("POST", "/devices/dev_phone/approve", url.Values{}, nil)
	rev := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String()
	if !strings.Contains(rev, "Approve device phone") || !strings.Contains(rev, "4711") {
		t.Fatalf("review: %s", rev)
	}
	if n := e.apply(w); n != "Approve device phone: applied, revision 42." || e.f.lastOp().GetApproveDevice().GetDeviceId() != "dev_phone" {
		t.Fatalf("approve: %q %v", n, e.f.lastOp())
	}
	for _, c := range []struct{ path, want string }{
		{"/devices/dev_laptop/approve", "does not wait"}, {"/devices/dev_laptop/reject", "does not wait"},
		{"/devices/nod_n1/revoke", "not for n1"}, {"/devices/dev_laptop/groups", "not for laptop"},
		{"/devices/dev_laptop/rename", "a new name is necessary"}, {"/devices/dev_none/revoke", "no device"},
	} {
		w := e.req("POST", c.path, url.Values{}, nil)
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), urlQuery(c.want)) {
			t.Errorf("%s: %d %s", c.path, w.Code, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"notebook"}}, nil))
	if op := e.f.lastOp().GetRenameDevice(); op.GetName() != "notebook" || op.GetDeviceId() != "dev_laptop" {
		t.Fatalf("rename: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/devices/dev_phone/reject", url.Values{}, nil))
	if op := e.f.lastOp().GetSetDeviceState(); op.GetState() != "revoked" || op.GetDeviceId() != "dev_phone" {
		t.Fatalf("reject: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/devices/nod_n1/groups", url.Values{"groups": {"db dev"}}, nil))
	if op := e.f.lastOp().GetSetNodeGroups(); op.GetNodeId() != "nod_n1" || strings.Join(op.GetGroupIds(), ",") != "grp_db,grp_dev" {
		t.Fatalf("node groups: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/devices/nod_n1/groups", url.Values{"groups": {"nope"}}, nil); !strings.Contains(w.Header().Get("Location"), urlQuery("No group nope")) {
		t.Error("an unknown group")
	}
	e.apply(e.req("POST", "/devices/nod_n1/outbound", url.Values{"strict": {"off"}}, nil))
	if op := e.f.lastOp().GetSetNodeStrictOutbound(); op.GetNodeId() != "nod_n1" || op.GetStrict() {
		t.Fatalf("strict outbound: %v", e.f.lastOp())
	}
	e.f.proposed = true
	if n := e.apply(e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil)); !strings.Contains(n, "proposed as chg_1") {
		t.Fatalf("four-eyes: %q", n)
	}
}

func TestUserAndGroupActions(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.apply(e.req("POST", "/users/usr_bob/disable", url.Values{}, nil))
	if op := e.f.lastOp().GetSetUserState(); op.GetUserId() != "usr_bob" || op.GetState() != "disabled" {
		t.Fatalf("disable: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/users/usr_bob/enable", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"), urlQuery("active already")) {
		t.Error("enable an active user")
	}
	e.apply(e.req("POST", "/groups/grp_dev/users", url.Values{"users": {"alice, bob"}}, nil))
	op := e.f.lastOp().GetSetGroupMembers()
	if op.GetGroupId() != "grp_dev" || strings.Join(op.GetUserIds(), ",") != "usr_alice,usr_bob" || strings.Join(op.GetDeviceIds(), ",") != "dev_phone" {
		t.Fatalf("group users (the devices stay): %v", op)
	}
	if w := e.req("POST", "/groups/grp_dev/users", url.Values{"users": {"carol"}}, nil); !strings.Contains(w.Header().Get("Location"), urlQuery("No user carol")) {
		t.Error("an unknown user")
	}
	e.apply(e.req("POST", "/groups/grp_dev/users", url.Values{"users": {"-"}}, nil))
	if op := e.f.lastOp().GetSetGroupMembers(); len(op.GetUserIds()) != 0 {
		t.Fatalf("- for none: %v", op)
	}
}

func TestChangesApproveAndReject(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/changes", nil, nil).Body.String()
	for _, want := range []string{"chg_1", "bob", "waits for you", "risk high", "not verified", "setDeviceState", "/changes/chg_1/approve"} {
		if !strings.Contains(b, want) {
			t.Errorf("changes without %q", want)
		}
	}
	w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil)
	loc := w.Header().Get("Location")
	rev := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(rev, "Approve change set chg_1") || !strings.Contains(rev, "By bob") || !strings.Contains(rev, `name="password"`) {
		t.Fatalf("approve review (a high change needs the step-up): %s", rev)
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if !e.f.called("stepup pw 123456") || !e.f.called("decide chg_1 true") || !strings.Contains(w.Header().Get("Location"), urlQuery("applied, revision 43")) {
		t.Fatalf("approve: %v %s", e.f.calls, w.Header().Get("Location"))
	}
	e.f.stepUp = time.Time{} // the step-up is old again: a rejection needs none
	w = e.req("POST", "/changes/chg_1/reject", url.Values{}, nil)
	loc = w.Header().Get("Location")
	if rev := e.req("GET", loc, nil, nil).Body.String(); strings.Contains(rev, `name="password"`) {
		t.Fatal("a rejection asks for the step-up")
	}
	n := e.apply(w)
	if !e.f.called("decide chg_1 false") || n != "Reject change set chg_1: rejected." {
		t.Fatalf("reject: %q %v", n, e.f.calls)
	}
	e.f.decided = true
	if w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"), urlQuery("decided on chg_1 already")) {
		t.Errorf("decided already: %s", w.Header().Get("Location"))
	}
	if w := e.req("POST", "/changes/chg_9/approve", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"), urlQuery("No proposal chg_9")) {
		t.Errorf("unknown proposal: %s", w.Header().Get("Location"))
	}
	if b := e.req("GET", "/changes", nil, nil).Body.String(); strings.Contains(b, "/changes/chg_1/approve") {
		t.Error("the decide buttons after the own decision")
	}
}

func TestPolicyEdit(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if b := e.req("GET", "/policy", nil, nil).Body.String(); !strings.Contains(b, "allow from user:alice to any") || !strings.Contains(b, "revision 7") {
		t.Fatalf("policy page: %s", b)
	}
	if b := e.req("GET", "/policy/edit", nil, nil).Body.String(); !strings.Contains(b, "<textarea") {
		t.Fatal("no text area")
	}
	w := e.req("POST", "/policy/edit", url.Values{"text": {"allow from user:alice to any\r\n"}}, nil)
	if !strings.Contains(w.Header().Get("Location"), urlQuery("did not change")) || e.f.called("prepare-ops") {
		t.Fatalf("unchanged (CRLF): %s", w.Header().Get("Location"))
	}
	w = e.req("POST", "/policy/edit", url.Values{"text": {"allow from user:alice to any\nSYNTAX here\n"}}, nil)
	if b := w.Body.String(); w.Code != http.StatusUnprocessableEntity || !strings.Contains(b, "unknown word SYNTAX") || !strings.Contains(b, "SYNTAX here") {
		t.Fatalf("error: %d %s", w.Code, b)
	}
	n := e.apply(e.req("POST", "/policy/edit", url.Values{"text": {"allow from user:alice to any\r\nallow from user:bob to any\r\n"}}, nil))
	if op := e.f.lastOp().GetSetPolicy(); op.GetText() != "allow from user:alice to any\nallow from user:bob to any\n" || n != "Set the policy: applied, revision 42." {
		t.Fatalf("set policy: %q %v", n, op)
	}
}

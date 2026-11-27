package gui

import (
	"context"
	"errors"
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
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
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
	w := &apiv1.WhoAmIResponse{Login: "alice", Roles: []string{"owner"}, HasCredentials: true, NetworkName: "home"}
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

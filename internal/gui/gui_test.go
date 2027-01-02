package gui

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
)

type fake struct {
	user        string                           // WhoAmI: the login of the user (default alice; S-536)
	waiting     *admin.Waiting                   // the answer of the count call (plan 67 B7); nil: from the lists
	whoBlock    chan struct{}                    // WhoAmI waits for it: no server node answers (plan 67 B3)
	advanced    bool                             // the advanced mode of the local settings (plan 55 §6)
	auditSince  time.Time                        // the argument of AuditEvents (plan 55 §6)
	revLimit    uint32                           // the argument of Revisions (plan 55 §6)
	debug       *localv1.GetDebugResponse        // LocalDebug (release 0.40: the debug grant)
	capture     *localv1.CaptureStatus           // LocalCapture (plan 75); nil: none
	exportLeft  time.Duration                    // ExportLocalCapture: the time of its context (S-657)
	backupRuns  int                              // RunBackup (plan 44)
	connected   []bool                           // the calls of SetConnected (release 0.33)
	forgetOK    bool                             // Forget: a node takes the self-revocation (release 0.33)
	descriptors int                              // the calls of IdpDescriptor (S-61)
	descValid   time.Duration                    // the validity of the last IdpDescriptor (plan 55 §6)
	dns         *localv1.LocalDNS                // the DNS of LocalStatus
	status      func(*localv1.GetStatusResponse) // changes the result of LocalStatus (release 0.33)
	mu          sync.Mutex
	now         func() time.Time
	session     bool
	stepUp      time.Time
	risk        apiv1.RiskClass
	calls       []string
	stepErr     error
	loginErr    error
	roles       []string // default owner
	ops         []*raftv1.Operation
	proposed    bool              // Submit gives a ProposedError (four-eyes)
	decided     bool              // alice approved chg_1 already
	extraOp     *raftv1.Operation // a second operation of chg_1
	policy      string
	passkeys    []*apiv1.OwnCredential
	pkErr       error // the answer of the node to a passkey ceremony

	// attCheck is the agent of CheckAttachment (plan 60); nil: no agent.
	attCheck func(*apiv1.Document, int) (*localv1.CheckAttachmentResponse, error)

	stepUpPolicy  string                      // auth.step_up.critical (default any)
	requirement   *raftv1.ApprovalRequirement // the requirement of the proposal chg_1 (plan 50, S-171)
	eachHint      bool                        // WhoAmI: recommend the step-up for each change set (S-03)
	eachChange    bool                        // auth.step_up.each_change (question 141)
	stepUpAuth    []string                    // the factors of the last step-up
	methods       []string                    // auth.methods (default with webauthn)
	recommend     bool
	offlineRoot   bool                      // the network has an offline root (Advanced)
	unmanaged     bool                      // Hosts has the unmanaged device router
	restricted    bool                      // the laptop is auto-restricted
	restrictions  []*apiv1.Restriction      // the causes of the restriction of the laptop (plan 79)
	phoneVpn      *apiv1.AndroidVpn         // the kill switch of Android of the phone (release 0.35)
	phoneFirewall *apiv1.HostFirewall       // the firewall of the phone as a gateway (release 0.41)
	phoneOverlaps []*apiv1.RouteOverlap     // the routes that overlap a local network of the phone (questions 534, 535)
	revoked       bool                      // Hosts has the revoked device old-tablet (release 0.27: the state filter)
	readOnly      string                    // WhoAmI: the read-only reason (release 0.27: a login on a device of another user)
	idleService   bool                      // Hosts has the idle service device srv-1 (release 0.28)
	closedTunnels []string                  // CloseTunnel (release 0.28)
	confirmation  *apiv1.DeviceConfirmation // the confirmation of this device at the login (plan 68 §4.6)
	wgAccessEndMs int64                     // the end of the network access of the WireGuard peer phone of alice
	warnings      []string                  // the warnings of the review of Prepare
	bobLapse      string                    // Users: the IdP account of bob lapsed with this reason (GUI review 0.54)
	halted        bool                      // a staged rollout is halted
	noCredentials bool                      // WhoAmI: the user has no credentials yet
	refusedIdp    string                    // WhoAmI: an IdP account, and oidc.local_credentials refused
	permittedIdp  string                    // WhoAmI: an IdP account without a password, and oidc.local_credentials permitted
	creds         []admin.Credentials
	idps          []*apiv1.Idp           // release 0.21
	olderServer   bool                   // the server node is release 0.20: no OIDC, edge and access calls
	managed       []*raftv1.ManagedScope // ConfigStatus (release 0.40, plan 43)
	byProposer    bool                   // chg_1 is a document of the proposer ci-dns (plan 43 §9)
	guarded       bool                   // chg_1 waits for break-glass (a managed scope); an approval keeps it proposed
	planNone      bool                   // PlanDocument: the network is the document (plan 55 §6)
	sealed        map[string]string      // the secrets of SealIdpSecrets (plan 55 §6)
	carrier       bool                   // LocalGrants has a carrier grant of this device (plan 47 §6.2)
	approvalCode  bool                   // the network requires the attestation device-approval (plan 47 §7.5)
	grantsDown    bool                   // LocalGrants fails: no node answers (S-225)
	prepareErr    error                  // the answer of Prepare
	downErr       error                  // the error of Hosts and ChangeSets (plan 67 B8)
	agreementOff  bool                   // the manifest: no agreement of a second node on the configurations
	many          int                    // Hosts has this number of more devices (plan 67 B5: a large network)
	submitGate    chan struct{}          // Submit waits for it (plan 67 B9: a slow change)
	submitStarted chan struct{}          // Submit sends to it when it starts
	approvers     uint32                 // Prepare: the approvers of the requirement (four-eyes; question 581)
}

// older is the answer of a server node of release 0.20 to a newer call (admin.ErrOlderServer).
func (f *fake) older(procedure string) error {
	if f.olderServer {
		return &admin.OlderServerError{Procedure: procedure}
	}
	return nil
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

func (f *fake) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	if f.whoBlock != nil {
		select {
		case <-f.whoBlock:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	roles := f.roles
	if roles == nil {
		roles = []string{"owner"}
	}
	user := f.user
	if user == "" {
		user = "alice"
	}
	w := &apiv1.WhoAmIResponse{UserId: "usr_" + user, Login: user, Roles: roles, HasCredentials: !f.noCredentials, NetworkName: "home",
		AuthMethods: f.methods, StepUpCritical: f.stepUpPolicy, RecommendPasskeyStepUp: f.recommend,
		StepUpEachChange: f.eachChange, RecommendEachChange: f.eachHint, ReadOnlyReason: f.readOnly}
	if f.idleService { // the screens of the limits: plan 70 §10a
		w.DeviceCount, w.DeviceLimit = 17, 20
	}
	if f.refusedIdp != "" {
		w.LocalCredentials, w.IdpAccount = "refused", f.refusedIdp
	}
	if f.permittedIdp != "" {
		w.LocalCredentials, w.IdpAccount = "permitted", f.permittedIdp
	}
	for _, i := range f.idps {
		w.Idps = append(w.Idps, i.GetName())
	}
	if w.AuthMethods == nil {
		w.AuthMethods = []string{"password", "recovery", "totp", "webauthn"}
	}
	if w.StepUpCritical == "" {
		w.StepUpCritical = "any"
	}
	if !f.session {
		return w, connect.NewError(connect.CodeUnauthenticated, errors.New("no session"))
	}
	w.Session = &signv1.Session{ExpiresMs: f.now().Add(time.Hour).UnixMilli(), StepUpUntilMs: f.stepUp.UnixMilli(),
		StepUpAuth: f.stepUpAuth}
	return w, nil
}

func (f *fake) Logout(context.Context) error {
	f.record("logout")
	f.session = false
	return nil
}

func (f *fake) Login(_ context.Context, login, password, code, recovery string) error {
	f.record("login " + login + " " + password + " " + code + " " + recovery)
	if f.loginErr != nil {
		return f.loginErr
	}
	f.session = true
	return nil
}

func (f *fake) StepUp(ctx context.Context, password, code string) error {
	return f.StepUpFor(ctx, nil, password, code)
}

func (f *fake) StepUpFor(_ context.Context, hash []byte, password, code string) error {
	if hash != nil {
		f.record(fmt.Sprintf("stepup-for %x", hash))
	}
	f.record("stepup " + password + " " + code)
	if f.stepErr != nil {
		return f.stepErr
	}
	f.stepUp = f.now().Add(10 * time.Minute)
	return nil
}

func (f *fake) LocalStatus(context.Context) (*localv1.GetStatusResponse, error) {
	st := &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home", DeviceState: "active",
		NebulaRunning: true, Tunnels: []*localv1.LocalTunnel{{Name: "n1", OverlayAddresses: []string{"10.87.0.1"}}},
		Exit: &localv1.LocalExit{Mode: "optional", ExitNodes: []string{"gw"}, Reason: "not selected"}, Dns: f.dns}
	if f.status != nil {
		f.status(st)
	}
	return st, nil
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
	raw    bool // the paths and the redirects with the base
	t      *testing.T
	s      *Server
	f      *fake
	h      http.Handler
	host   string
	cookie *http.Cookie
	now    time.Time
}

func newEnv(t *testing.T) *env { return newEnvWith(t, nil) }

// newEnvWith is newEnv with more options (for example Desktop, release 0.29).
func newEnvWith(t *testing.T, edit func(*Options)) *env {
	e := &env{t: t, now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	e.f = &fake{now: func() time.Time { return e.now }, risk: apiv1.RiskClass_RISK_CLASS_LOW}
	o := Options{Now: func() time.Time { return e.now }}
	if edit != nil {
		edit(&o)
	}
	s, err := New(e.f, o)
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
	// The pages are below the base (F40); the tests use the paths without it.
	if strings.HasPrefix(path, "/") && !strings.HasPrefix(path, e.s.prefix) && !e.raw {
		path = e.s.prefix + path[1:]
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
	return e.unbase(w)
}

// unbase takes the base out of the redirect and the body (the tests use the paths without it).
func (e *env) unbase(w *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	if e.raw {
		return w
	}
	if loc := w.Header().Get("Location"); strings.HasPrefix(loc, e.s.prefix) {
		w.Header().Set("Location", "/"+loc[len(e.s.prefix):])
	}
	b := strings.ReplaceAll(w.Body.String(), e.s.prefix, "/")
	w.Body.Reset()
	w.Body.WriteString(b)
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
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != e.s.prefix {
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

// TestDevicePageDNSFull (plan 31, question 170): the mode full (for example with an exit node) is not "off".
func TestDevicePageDNSFull(t *testing.T) {
	e := newEnv(t)
	e.f.dns = &localv1.LocalDNS{Mode: "full", Reason: "an exit node is in use: all names go to dns.servers (exit.dns)",
		Zone: "home.internal", Names: 3, Resolved: true, ResolvedDetail: "resolved sends all names"}
	e.login()
	b := e.req("GET", "/device", nil, nil).Body.String()
	if strings.Contains(b, "off:") || !strings.Contains(b, "full, zone home.internal") ||
		!strings.Contains(b, "an exit node is in use") {
		t.Errorf("device page:\n%s", b)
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
	// Plan 55 §6: another user on this device (login -user).
	if b := e.req("GET", "/login", nil, nil).Body.String(); !strings.Contains(b, `name="user"`) {
		t.Fatal("the login page has no field for another user")
	}
	w = e.req("POST", "/login", url.Values{"user": {" bob "}, "password": {"pw2"}, "code": {"654321"}}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("login bob pw2 654321 ") {
		t.Fatalf("login of another user: %d %v", w.Code, e.f.calls)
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
	if f.downErr != nil {
		return nil, f.downErr
	}
	hosts := []*apiv1.Device{
		{Id: "dev_laptop", Name: "laptop", Owner: "alice", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: "10.87.0.16",
			OperationalNotAfterMs: f.now().Add(48 * time.Hour).UnixMilli(), LastSeenMs: f.now().UnixMilli(), SeenVia: []string{"n1"}},
		{Id: "dev_phone", Name: "phone", Owner: "bob", State: apiv1.DeviceState_DEVICE_STATE_PENDING, VerificationCode: "4711",
			Groups: []string{"dev"}, LastSeenMs: f.now().Add(-3 * time.Hour).UnixMilli()},
		{Id: "nod_n1", Name: "n1", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, ServerNode: true, Groups: []string{"mg:node", "db"},
			OperationalNotAfterMs: f.now().Add(2 * time.Hour).UnixMilli()},
	}
	if f.restricted {
		hosts[0].RestrictedUntilMs = f.now().Add(72 * time.Hour).UnixMilli()
	}
	hosts[0].Restrictions = f.restrictions
	hosts[1].AndroidVpn = f.phoneVpn
	hosts[1].HostFirewall = f.phoneFirewall
	hosts[1].RouteOverlaps = f.phoneOverlaps
	if f.idleService {
		hosts = append(hosts, &apiv1.Device{Id: "dev_srv", Name: "srv-1", Owner: "profile:prf_servers",
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, IdleReason: "idle: no renewal for longer than 7 days; an admin must " +
				"confirm this device", IdleLimitMs: 7 * 24 * 3600_000, IdleLayer: "profile", OwnIdleMs: -1, OwnConfirmMs: -1})
	}
	if f.revoked {
		hosts = append(hosts, &apiv1.Device{Id: "dev_tablet", Name: "old-tablet", Owner: "bob",
			State: apiv1.DeviceState_DEVICE_STATE_REVOKED})
	}
	if f.unmanaged {
		hosts = append(hosts, &apiv1.Device{Id: "dev_router", Name: "router", Owner: "alice",
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, UnmanagedLifetimeMs: 30 * 24 * 3600_000})
	}
	for i := range f.many {
		hosts = append(hosts, &apiv1.Device{Id: fmt.Sprintf("dev_m%04d", i), Name: fmt.Sprintf("m%04d", i), Owner: "alice",
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: fmt.Sprintf("10.87.%d.%d", 8+i/250, 1+i%250),
			Groups: []string{"dev"}, OperationalNotAfterMs: f.now().Add(48 * time.Hour).UnixMilli()})
	}
	return hosts, nil
}

func (f *fake) RevokeDeviceLocal(_ context.Context, name string) (bool, error) {
	f.record("revoke-local " + name)
	return false, nil
}

func (f *fake) RevokeWireGuardPeerLocal(_ context.Context, id string) (bool, error) {
	f.record("revoke-peer-local " + id)
	return false, nil
}

func (f *fake) Users(context.Context) ([]*apiv1.User, error) {
	bob := &apiv1.User{Id: "usr_bob", Login: "bob", State: "active"}
	if f.bobLapse != "" {
		bob.Idp, bob.IdpKey, bob.IdpLapse = "corp", "bob-key", f.bobLapse
	}
	return []*apiv1.User{{Id: "usr_alice", Login: "alice", State: "active", Roles: []string{"owner"},
		EffectiveIdleMs: 30 * 86400_000, EffectiveIdleLayer: "network", EffectiveConfirmMs: 8 * 3600_000,
		EffectiveConfirmLayer: "group:dev", ConfirmGroups: 1}, bob}, nil
}

func (f *fake) Groups(context.Context) ([]*apiv1.Group, error) {
	return []*apiv1.Group{{Id: "grp_dev", Name: "dev", Users: []string{"alice"}, Devices: []string{"phone"}, MemberCount: 2,
		IdleMs: -1, ConfirmMs: 8 * 3600_000}, {Id: "grp_db", Name: "db", IdleMs: -1, ConfirmMs: -1}}, nil
}

// LoginConfirmation and RenewNow: the confirmation of this device at the last login, and the renewal at once (plan
// 68 §4.6).
func (f *fake) LoginConfirmation() *apiv1.DeviceConfirmation { return f.confirmation }

func (f *fake) RenewNow(context.Context) (bool, error) {
	f.record("renew-now")
	return false, nil
}

func (f *fake) AllUsers(ctx context.Context) ([]*apiv1.User, error) {
	us, _ := f.Users(ctx)
	return append(us, &apiv1.User{Id: "usr_carol", Login: "carol", State: "removed",
		RemovedMs: f.now().Add(-48 * time.Hour).UnixMilli()}), nil
}

func (f *fake) AuditEvents(_ context.Context, since time.Time) ([]*apiv1.AuditEvent, error) {
	f.auditSince = since
	return []*apiv1.AuditEvent{{TimeMs: f.now().Add(-time.Hour).UnixMilli(), Action: "device.enroll", Actor: "alice", Target: "laptop"},
		{TimeMs: f.now().Add(-time.Minute).UnixMilli(), Action: "alert.login_failed", Actor: "bob"}}, nil
}

func (f *fake) Waiting(ctx context.Context, userID string) (admin.Waiting, error) {
	if f.waiting != nil {
		return *f.waiting, nil
	}
	ds, err := f.Hosts(ctx)
	if err != nil {
		return admin.Waiting{}, err
	}
	cs, err := f.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
	if err != nil {
		return admin.Waiting{}, err
	}
	return admin.CountWaiting(ds, cs, userID), nil
}

func (f *fake) ChangeSets(_ context.Context, state apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error) {
	if f.downErr != nil {
		return nil, f.downErr
	}
	if state == apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT {
		return f.conflicts(), nil
	}
	cs := &raftv1.ChangeSet{Id: "chg_1", AuthorUserId: "usr_bob", Origin: "claude",
		ExpiresMs: f.now().Add(time.Hour).UnixMilli(),
		Operations: append([]*raftv1.Operation{admin.Op(&raftv1.SetDeviceState{DeviceId: "dev_laptop", State: "revoked"})},
			opList(f.extraOp)...)}
	if f.byProposer {
		cs.AuthorUserId, cs.ProposerId, cs.Origin = "", fakeProposerID, "ci: pipeline 7"
		cs.DocumentHash, cs.DocumentTypes = bytes.Repeat([]byte{0xab}, 32), []string{"dns"}
	}
	body, _ := proto.Marshal(cs)
	g := &apiv1.GetChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED,
		ChangeSet: &signv1.Signed{Body: body},
		Effects: &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_HIGH, ChangedHosts: []string{"laptop"},
			Requirement: f.requirement}}
	if f.guarded {
		g.Effects.Guard = "the object type dns is managed by a file: change the file (magrathea config propose), or use " +
			"break-glass"
		g.Effects.Warnings = []string{g.Effects.Guard}
	}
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

// fakeDecision is a decision whose passkey assertion comes later (F21).
type fakeDecision struct {
	f       *fake
	id      string
	approve bool
}

func (d *fakeDecision) Challenge() []byte { return []byte("challenge of " + d.id) }

func (d *fakeDecision) Submit(ctx context.Context, a *raftv1.PasskeyAssertion) (*apiv1.ApproveChangeSetResponse, error) {
	d.f.record(fmt.Sprintf("assertion %x", a.GetCredentialId()))
	return d.f.DecideReviewed(ctx, d.id, nil, d.approve)
}

func (f *fake) PrepareDecision(_ context.Context, id string, reviewed []byte, approve bool) (Decision, error) {
	f.record(fmt.Sprintf("prepare %s %v", id, approve))
	f.record(fmt.Sprintf("reviewed %s %x", id, reviewed))
	return &fakeDecision{f: f, id: id, approve: approve}, nil
}

func (f *fake) DecideReviewed(_ context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	f.record(fmt.Sprintf("decide %s %v", id, approve))
	if reviewed != nil {
		f.record(fmt.Sprintf("reviewed %s %x", id, reviewed))
	}
	if !approve {
		return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED}, nil
	}
	if f.guarded {
		return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED}, nil
	}
	return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED, Revision: 43}, nil
}

// JoinTexts of the fake: the value of the class token wlt_mcp of a proposal is on this device (S-631).
func (f *fake) JoinTexts(_ context.Context, d *admin.Decoded) map[string]string {
	for _, op := range d.CS.GetOperations() {
		if op.GetCreateWorkloadToken().GetId() == "wlt_mcp" {
			return map[string]string{"wlt_mcp": "MGJ1:WORKLOADTEXT"}
		}
	}
	return nil
}

func (f *fake) JoinTextFor(_ context.Context, id string) (string, error) {
	if id != "tok_mcp" {
		return "", errors.New("the value of token " + id + " is not on this device")
	}
	return "MGT1:secret-of-" + id, nil
}

type fakePending struct{ f *fake }

// Begin makes the change set before its approval (the passkey or the step-up for it).
func (p fakePending) Begin(context.Context) (Asserted, error) {
	p.f.record("begin")
	return fakeAsserted(p), nil
}

type fakeAsserted struct{ f *fake }

func (a fakeAsserted) Challenge() []byte     { return []byte("challenge of the change set") }
func (a fakeAsserted) ChangeSetHash() []byte { return []byte("hash of the change set") }
func (a fakeAsserted) Submit(ctx context.Context, pa *raftv1.PasskeyAssertion) (uint64, error) {
	a.f.record(fmt.Sprintf("assertion %x", pa.GetCredentialId()))
	return fakePending(a).Submit(ctx)
}

func (p fakePending) Submit(context.Context) (uint64, error) {
	p.f.record("submit")
	if p.f.submitGate != nil {
		p.f.submitStarted <- struct{}{}
		<-p.f.submitGate
	}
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
	if f.prepareErr != nil {
		return nil, nil, f.prepareErr
	}
	if t := ops[0].GetSetPolicy().GetText(); strings.Contains(t, "SYNTAX") {
		return nil, nil, errors.New("line 2: unknown word SYNTAX")
	}
	e := &apiv1.Effects{RiskClass: f.risk, Warnings: f.warnings}
	if f.approvers > 0 {
		e.Requirement = &raftv1.ApprovalRequirement{Approvers: f.approvers}
	}
	return e, fakePending{f}, nil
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
		if b := w.Body.String(); !strings.Contains(b, `href="/audit"`) || !strings.Contains(b, "1 waiting device") ||
			!strings.Contains(b, "1 proposal waits for you") {
			t.Errorf("%s: tabs or badge missing", p)
		}
	}
	b := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{"laptop", "phone", "4711", "server node", "/devices/dev_phone/approve", "/devices/nod_n1/groups",
		`value="db"`, "online via n1", "seen 3h ago"} {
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
	if b := e.req("GET", "/devices", nil, map[string]string{"X-Magrathea-Part": "main"}).Body.String(); strings.Contains(b, "<nav") || !strings.Contains(b, "phone") {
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
		{"/devices/nod_n1/revoke", "not for n1"}, {"/devices/dev_laptop/outbound", "not for laptop"},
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
	// The removal (question 176): the review, then RemoveUser.
	e.apply(e.req("POST", "/users/usr_bob/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetRemoveUser(); op.GetUserId() != "usr_bob" {
		t.Fatalf("remove: %v", e.f.lastOp())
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
	for _, want := range []string{"chg_1", "bob", "waits for you", "risk high", "not verified", "Set device state", "/changes/chg_1/approve"} {
		if !strings.Contains(b, want) {
			t.Errorf("changes without %q", want)
		}
	}
	w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil)
	loc := w.Header().Get("Location")
	rev := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(rev, "Approve change set chg_1") || !strings.Contains(rev, "by bob") || !strings.Contains(rev, `name="password"`) {
		t.Fatalf("approve review (a high change needs the step-up): %s", rev)
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if !e.f.called("stepup pw 123456") || !e.f.called("decide chg_1 true") || !strings.Contains(w.Header().Get("Location"), urlQuery("applied, revision 43")) {
		t.Fatalf("approve: %v %s", e.f.calls, w.Header().Get("Location"))
	}
	// S-92: the decision names the body of the review, so that the client refuses another body for the ID.
	shown, _ := e.f.ChangeSets(context.Background(), apiv1.ChangeSetState_CHANGE_SET_STATE_UNSPECIFIED)
	if want := fmt.Sprintf("reviewed chg_1 %x", admin.Decode(shown[0]).BodyHash()); !e.f.called(want) {
		t.Fatalf("approve without the hash of the review (%s): %v", want, e.f.calls)
	}
	// The step-up is old again: the rejection of a high proposal of another user needs one too (F17).
	e.f.stepUp = time.Time{}
	w = e.req("POST", "/changes/chg_1/reject", url.Values{}, nil)
	loc = w.Header().Get("Location")
	if rev := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(rev, `name="password"`) {
		t.Fatal("a rejection does not ask for the step-up")
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"654321"}}, nil)
	u, _ := url.Parse(w.Header().Get("Location"))
	n := u.Query().Get("notice")
	if !e.f.called("stepup pw 654321") || !e.f.called("decide chg_1 false") || n != "Reject change set chg_1 by bob: rejected." {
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

// TestPolicyNow (plan 55 §6): "Without the canary phase" adds RolloutNow, as admin policy set -now.
func TestPolicyNow(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if b := e.req("GET", "/policy/edit", nil, nil).Body.String(); !strings.Contains(b, `name="now"`) {
		t.Fatal("no choice now")
	}
	e.apply(e.req("POST", "/policy/edit", url.Values{"text": {"allow from user:bob to any\n"}, "now": {"on"}}, nil))
	if e.f.lastOp().GetRolloutNow() == nil || e.f.ops[len(e.f.ops)-2].GetSetPolicy() == nil {
		t.Fatalf("policy now: %v", e.f.ops)
	}
	e.apply(e.req("POST", "/policy/edit", url.Values{"text": {"allow from user:carol to any\n"}}, nil))
	if e.f.lastOp().GetSetPolicy() == nil {
		t.Fatalf("policy without now: %v", e.f.lastOp())
	}
}

func (f *fake) BeginWebAuthn(_ context.Context, kind, login, origin string) ([]byte, *signv1.Signed, error) {
	f.record(fmt.Sprintf("begin %s %s %s", kind, login, origin))
	if f.pkErr != nil {
		return nil, nil, f.pkErr
	}
	return []byte(`{"challenge":"Y2hhbGxlbmdl","rpId":"localhost"}`), &signv1.Signed{Body: []byte("token-" + kind)}, nil
}

func (f *fake) LoginWebAuthn(_ context.Context, ch *signv1.Signed, resp []byte) error {
	f.record("pk-login " + string(ch.GetBody()) + " " + string(resp))
	f.session = true
	return nil
}

func (f *fake) StepUpWebAuthn(ctx context.Context, ch *signv1.Signed, resp []byte) error {
	return f.StepUpWebAuthnFor(ctx, nil, ch, resp)
}

func (f *fake) StepUpWebAuthnFor(_ context.Context, hash []byte, ch *signv1.Signed, resp []byte) error {
	if hash != nil {
		f.record(fmt.Sprintf("pk-stepup-for %x", hash))
	}
	f.record("pk-stepup " + string(ch.GetBody()) + " " + string(resp))
	f.stepUp = f.now().Add(10 * time.Minute)
	f.stepUpAuth = []string{"webauthn"}
	return nil
}

func (f *fake) RegisterPasskey(_ context.Context, name string, ch *signv1.Signed, resp []byte) error {
	f.record("pk-register " + name + " " + string(ch.GetBody()) + " " + string(resp))
	f.passkeys = append(f.passkeys, &apiv1.OwnCredential{Id: "crd_pk", Type: "webauthn", Name: name})
	return nil
}

func (f *fake) RemovePasskey(_ context.Context, id string) error {
	f.record("pk-remove " + id)
	return nil
}

func (f *fake) OwnCredentials(context.Context) ([]*apiv1.OwnCredential, error) {
	return append([]*apiv1.OwnCredential{{Id: "crd_pw", Type: "password"}, {Id: "crd_totp", Type: "totp"}}, f.passkeys...), nil
}

// ceremony runs /webauthn/begin and /webauthn/finish as the script of the GUI does.
func (e *env) ceremony(kind, name string) (map[string]any, *httptest.ResponseRecorder) {
	e.t.Helper()
	w := e.postJSON("/webauthn/begin", map[string]any{"kind": kind})
	if w.Code != http.StatusOK {
		return nil, w
	}
	var begin map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &begin); err != nil {
		e.t.Fatal(err)
	}
	return begin, e.postJSON("/webauthn/finish", map[string]any{"id": begin["id"], "name": name,
		"response": map[string]any{"id": "credential"}, "next": "/account"})
}

func (e *env) postJSON(path string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", e.s.prefix+strings.TrimPrefix(path, "/"), strings.NewReader(string(b)))
	r.Host = e.host
	r.Header.Set("Origin", "http://"+e.host)
	r.Header.Set("Content-Type", "application/json")
	if e.cookie != nil {
		r.AddCookie(e.cookie)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return e.unbase(w)
}

func TestPasskeyCeremonies(t *testing.T) {
	e := newEnv(t)
	e.login()
	origin := "http://" + e.host

	// Login with a passkey alone (question 138): the login of the device owner, the origin of the GUI.
	begin, w := e.ceremony("login", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":"/account"`) {
		t.Fatalf("passkey login: %d %s", w.Code, w.Body)
	}
	if opts, _ := json.Marshal(begin["options"]); !strings.Contains(string(opts), `"rpId":"localhost"`) {
		t.Errorf("options: %s", opts)
	}
	if !e.f.called("begin login alice "+origin) || !e.f.called(`pk-login token-login {"id":"credential"}`) {
		t.Fatalf("calls %v", e.f.calls)
	}
	// A ceremony is single use.
	if w := e.postJSON("/webauthn/finish", map[string]any{"id": begin["id"], "response": map[string]any{}}); w.Code != http.StatusConflict {
		t.Errorf("a second finish: %d", w.Code)
	}
	if w := e.postJSON("/webauthn/begin", map[string]any{"kind": "admin"}); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown kind: %d", w.Code)
	}
	// Without the cookie, or from another origin: refused before the backend.
	e.f.calls = nil
	c := e.cookie
	e.cookie = nil
	if w := e.postJSON("/webauthn/begin", map[string]any{"kind": "login"}); w.Code != http.StatusForbidden || e.f.called("begin") {
		t.Errorf("without the cookie: %d", w.Code)
	}
	e.cookie = c
	_, port, _ := net.SplitHostPort(e.host)
	e.host = "127.0.0.1:" + port // the RP ID localhost does not match
	if w := e.postJSON("/webauthn/begin", map[string]any{"kind": "login"}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "http://localhost:") {
		t.Errorf("passkeys on 127.0.0.1: %d %s", w.Code, w.Body)
	}
	e.host = "localhost:" + port

	// Register (with the name), step-up, remove; the account page.
	if _, w := e.ceremony("register", "yubikey"); w.Code != http.StatusOK || !e.f.called("pk-register yubikey token-register") {
		t.Fatalf("register: %d %v", w.Code, e.f.calls)
	}
	if _, w := e.ceremony("step-up", ""); w.Code != http.StatusOK || !e.f.called("pk-stepup token-step-up") {
		t.Fatalf("step-up: %d %v", w.Code, e.f.calls)
	}
	b := e.req("GET", "/account", nil, nil).Body.String()
	for _, want := range []string{"yubikey", `data-passkey="register"`, "/account/passkeys/crd_pk/remove", "password", "totp"} {
		if !strings.Contains(b, want) {
			t.Errorf("account without %q", want)
		}
	}
	// S-03 of the review of 2026-11-29: the recommendation of the step-up for each change set.
	if strings.Contains(b, "two or more owners") {
		t.Error("the recommendation without the hint of the node")
	}
	e.f.eachHint = true
	if b := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(b, "two or more owners and admins") {
		t.Error("the account page without the recommendation of the step-up for each change set")
	}
	e.f.eachHint = false
	if w := e.req("POST", "/account/passkeys/crd_pk/remove", url.Values{}, nil); w.Code != http.StatusSeeOther || !e.f.called("pk-remove crd_pk") {
		t.Errorf("remove: %d", w.Code)
	}
	// The node refuses (for example: passkeys off): the message, without the code of the API.
	e.f.pkErr = connect.NewError(connect.CodeFailedPrecondition, errors.New("passkeys are off in this network"))
	if w := e.postJSON("/webauthn/begin", map[string]any{"kind": "register"}); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), `"passkeys are off in this network"`) {
		t.Errorf("refusal: %d %s", w.Code, w.Body)
	}
}

func TestAccountStepUpForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true // the step-up is old
	b := e.req("GET", "/account", nil, nil).Body.String()
	if !strings.Contains(b, `action="/account/step-up"`) || strings.Contains(b, `data-passkey="register"`) {
		t.Fatal("without a step-up: the step-up form, not the registration")
	}
	if w := e.req("POST", "/account/step-up", url.Values{"password": {"pw"}, "code": {"123456"}}, nil); w.Code != http.StatusSeeOther ||
		!e.f.called("stepup pw 123456") {
		t.Fatalf("step-up: %d", w.Code)
	}
	if b := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(b, `data-passkey="register"`) {
		t.Fatal("after the step-up: no registration")
	}
	e.f.session = false
	if w := e.req("GET", "/account", nil, nil); !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Error("the account without a session")
	}
}

// TestLogout (plan 55 §6): the page Account ends the session of the user on this device (magrathea logout); the
// session file is stored without it.
func TestLogout(t *testing.T) {
	saved := 0
	e := newEnvWith(t, func(o *Options) { o.OnLogin = func() error { saved++; return nil } })
	e.login()
	e.f.session = true
	if b := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(b, `action="/logout"`) {
		t.Fatal("the page Account has no logout")
	}
	saved = 0
	w := e.req("POST", "/logout", url.Values{}, nil)
	if w.Code != http.StatusSeeOther || !e.f.called("logout") || e.f.session || saved != 1 ||
		!strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatalf("logout: %d %q, session %v, saved %d", w.Code, w.Header().Get("Location"), e.f.session, saved)
	}
}

func TestLoginOnly(t *testing.T) {
	e := newEnv(t)
	done := make(chan struct{})
	e.s.o.LoginOnly, e.s.o.Done = true, func() { close(done) }
	e.login()
	if w := e.req("GET", "/device", nil, nil); !strings.HasPrefix(w.Header().Get("Location"), "/login?next=/done") {
		t.Fatalf("login only: %s", w.Header().Get("Location"))
	}
	if b := e.req("GET", "/login?next=/done", nil, nil).Body.String(); strings.Contains(b, "<nav") || !strings.Contains(b, `data-passkey="login"`) {
		t.Fatal("the login page of login -webauthn")
	}
	if _, w := e.ceremony("login", ""); !strings.Contains(w.Body.String(), `"next":"/done"`) {
		t.Fatalf("after the passkey login: %s", w.Body)
	}
	if b := e.req("GET", "/done", nil, nil).Body.String(); !strings.Contains(b, "Logged in") {
		t.Fatal("done page")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Done was not called")
	}
}

// TestPasskeyOnlyStepUp: under auth.step_up.critical webauthn, a critical change needs a passkey in its approval
// (question 133; from 0.14 the assertion over the approval, question 150); a medium change keeps the password and
// TOTP.
func TestPasskeyOnlyStepUp(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.stepUpPolicy = true, "webauthn"
	e.f.stepUp, e.f.stepUpAuth = e.now.Add(10*time.Minute), []string{"password", "totp"} // a valid step-up, without a passkey
	e.f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	b := e.req("GET", loc, nil, nil).Body.String()
	if strings.Contains(b, `name="password"`) || !strings.Contains(b, `data-passkey="approve"`) {
		t.Fatalf("the review of a critical change: %s", b)
	}
	w := e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if w.Code != http.StatusConflict || e.f.called("stepup") || e.f.called("submit") {
		t.Fatalf("a password step-up for a critical change: %d %v", w.Code, e.f.calls)
	}
	rid := strings.TrimPrefix(loc, "/review/")
	begin := e.postJSON("/webauthn/begin", map[string]any{"kind": "approve", "review": rid})
	var bg struct{ ID string }
	if err := json.Unmarshal(begin.Body.Bytes(), &bg); err != nil || bg.ID == "" {
		t.Fatalf("begin: %s", begin.Body)
	}
	resp := map[string]any{"rawId": "q80", "response": map[string]any{"authenticatorData": "AA", "clientDataJSON": "e30",
		"signature": "AQ"}}
	if fin := e.postJSON("/webauthn/finish", map[string]any{"id": bg.ID, "response": resp, "next": loc}); fin.Code != http.StatusOK {
		t.Fatalf("finish: %s", fin.Body)
	}
	if w := e.req("POST", loc, url.Values{"action": {"apply"}}, nil); w.Code != http.StatusSeeOther || !e.f.called("begin") ||
		!e.f.called("assertion abcd") || !e.f.called("submit") {
		t.Fatalf("apply with the passkey: %d %v", w.Code, e.f.calls)
	}
	e.f.risk, e.f.stepUpAuth = apiv1.RiskClass_RISK_CLASS_MEDIUM, nil
	e.f.stepUp = time.Time{}
	loc = e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"x"}}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, `name="password"`) {
		t.Fatal("a medium change: the password step-up")
	}
}

func TestAccountNotes(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.stepUp = true, e.now.Add(10*time.Minute)
	e.f.methods, e.f.recommend = []string{"password", "totp"}, false
	if b := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(b, "Passkeys are off") {
		t.Error("no note: passkeys off")
	}
	e.f.methods, e.f.recommend = nil, true
	if b := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(b, "the step-up of critical changes webauthn") {
		t.Error("no recommendation for the owner")
	}
	e.f.roles = []string{"viewer"}
	if b := e.req("GET", "/account", nil, nil).Body.String(); strings.Contains(b, "the step-up of critical changes webauthn") {
		t.Error("the recommendation for a viewer")
	}
}

func (f *fake) BeginOidc(_ context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error) {
	f.record(fmt.Sprintf("begin oidc %s %s %d %v", req.GetIdp(), req.GetFlow(), req.GetPort(), req.GetStepUp()))
	return &apiv1.BeginOidcLoginResponse{Challenge: &signv1.Signed{Body: []byte("challenge")},
		AuthorizationUrl: "https://idp.example.com/auth?state=s1", ExpiresMs: f.now().Add(10 * time.Minute).UnixMilli()}, nil
}

func (f *fake) CompleteOidc(_ context.Context, req *apiv1.CompleteOidcLoginRequest) (bool, error) {
	f.record("complete oidc " + string(req.GetChallenge().GetBody()) + " " + req.GetState() + " " + req.GetCode())
	if req.GetState() != "s1" {
		return false, connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC login failed: the state"))
	}
	f.mu.Lock()
	f.session = true
	f.mu.Unlock()
	return false, nil
}

func (f *fake) ListIdps(context.Context) ([]*apiv1.Idp, error) {
	return f.idps, f.older("/magrathea.api.v1.AdminService/ListIdps")
}

func (f *fake) ListIdpsFull(context.Context) (*apiv1.ListIdpsResponse, error) {
	return &apiv1.ListIdpsResponse{OidcRoleDevice: "role-waits"}, nil
}

func (f *fake) IdentityRules(context.Context) (string, error) {
	if err := f.older("/magrathea.api.v1.AdminService/GetIdentityRules"); err != nil {
		return "", err
	}
	return "enroll corp mode approval\n", nil
}

func (f *fake) IdpDescriptor(_ context.Context, idp string, valid time.Duration) (string, error) {
	f.descriptors++
	f.descValid = valid
	return "MGJ1:" + idp, nil
}

func (f *fake) IdpGroups(_ context.Context, idp string) (*apiv1.ListIdpGroupsResponse, error) {
	return &apiv1.ListIdpGroupsResponse{Candidates: []*apiv1.IdpValue{{Value: "vpn-eng", Users: 3}},
		Memberships: []*apiv1.RuleMembership{{Login: "bob", UserId: "usr_bob", Group: "ops", GroupId: "grp_ops", State: "proposed"}}}, nil
}

func (f *fake) GroupIdpOp(_ context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error) {
	return &raftv1.SetGroupIdp{GroupId: "grp_" + group, IdpId: idp, IdpValue: value}, nil
}

func (f *fake) AccessRequests(context.Context) (*apiv1.ListAccessRequestsResponse, error) {
	if err := f.older("/magrathea.api.v1.AdminService/ListAccessRequests"); err != nil {
		return nil, err
	}
	return &apiv1.ListAccessRequestsResponse{RequestAccess: true, Requests: []*apiv1.AccessRequest{{Id: "acr_1", Name: "phone",
		VerificationCode: "ABC-DEF", ClaimedName: "Dana <b>", State: "open"}}}, nil
}

func (f *fake) AccessDecisionOp(_ context.Context, ref string, owner *admin.AccessOwner) (*raftv1.DecideAccessRequest, error) {
	op := &raftv1.DecideAccessRequest{RequestId: ref}
	if owner != nil {
		op.Approve, op.Mode, op.DeviceId, op.UserId = true, owner.Mode, "dev_new", owner.User
		if owner.NewUser != nil {
			op.NewUser = &raftv1.CreateUser{Id: "usr_new", Login: owner.NewUser.GetLogin(), DisplayName: owner.NewUser.GetDisplayName(),
				Roles: owner.NewUser.GetRoles()}
		}
	}
	return op, nil
}

func (f *fake) ScimState(_ context.Context, idp string) (*apiv1.GetScimStateResponse, error) {
	if err := f.older("/magrathea.api.v1.AdminService/GetScimState"); err != nil {
		return nil, err
	}
	return &apiv1.GetScimStateResponse{Token: true, Users: 3, Held: []*apiv1.ScimHeldUser{{UserId: "usr_bob", Login: "bob"}}}, nil
}

func (f *fake) Edges(context.Context) ([]*apiv1.EdgeAttachment, error) {
	if err := f.older("/magrathea.api.v1.AdminService/ListEdges"); err != nil {
		return nil, err
	}
	return []*apiv1.EdgeAttachment{{PublicUrl: "https://join.example.org/n/home"}}, nil
}

func (f *fake) PutIdpOp(_ context.Context, spec admin.IdpSpec) (*raftv1.PutIdp, error) {
	op := &raftv1.PutIdp{Id: "idp_1", Name: spec.Name, Issuer: spec.Issuer, Coupling: spec.Coupling, InsecureHttp: spec.InsecureHTTP,
		Settings: spec.Settings}
	for _, c := range spec.Clients {
		op.Clients = append(op.Clients, &raftv1.IdpClient{Kind: c.Kind, ClientId: c.ClientID, Auth: "none"})
		if c.Secret != "" {
			op.Clients[len(op.Clients)-1].Auth, op.Clients[len(op.Clients)-1].SealedSecret = "secret", []byte("sealed")
		}
	}
	return op, nil
}

func (f *fake) LinkUserIdpOp(_ context.Context, login, idp, key string) (*raftv1.SetUserIdp, error) {
	return &raftv1.SetUserIdp{UserId: "usr_" + login, IdpId: idp, IdpKey: key}, nil
}

func (f *fake) SetConnected(_ context.Context, connected bool) error {
	f.connected = append(f.connected, connected)
	return nil
}

// Forget fails without a node unless localOnly; f.forgetOK lets the node take it (release 0.33).
func (f *fake) Forget(_ context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error) {
	f.record(fmt.Sprintf("forget %s %v", network, localOnly))
	if network != "home" {
		return nil, errors.New("agent: the name does not match the network of this device")
	}
	switch {
	case f.forgetOK:
		return &localv1.ForgetResponse{Revoked: true, Deleted: true}, nil
	case localOnly:
		return &localv1.ForgetResponse{Deleted: true, Statement: "MGL1:abc", JoinFile: "/etc/magrathea/join.mgjoin"}, nil
	}
	return &localv1.ForgetResponse{Error: "no node answers", Statement: "MGL1:abc"}, nil
}

func (f *fake) Webhook(context.Context) (*apiv1.GetWebhookResponse, error) {
	return &apiv1.GetWebhookResponse{Url: "https://hooks.example.com", Events: []string{"device.pending"}, Waiting: 2}, nil
}

func (f *fake) Approvals(context.Context) (*apiv1.GetApprovalsResponse, error) {
	t := fsm.FloorTable()
	t.High.StepUp, t.High.Approvers, t.High.ApproverRole, t.High.ApproverStepUp = "each-change", 2, "owner", "each-change"
	t.Critical = proto.Clone(t.High).(*raftv1.ApprovalRequirement)
	return &apiv1.GetApprovalsResponse{Active: t, Enabled: true}, nil
}

func (f *fake) BackupStatus(context.Context) (*apiv1.GetBackupStatusResponse, error) {
	return &apiv1.GetBackupStatusResponse{Enabled: true, IntervalMs: 86400_000, MaxAgeMs: 172800_000, WaitingMs: 259200_000,
		Recipients: []string{"age1example"}, Targets: []*apiv1.BackupTargetStatus{{State: "pending", PendingUntilMs: 1,
			Pending: &raftv1.BackupTarget{Id: "bkt_1", Name: "offsite", Kind: "webdav", Endpoint: "https://dav.example.org/b/",
				AccessKey: "mg"}, Warnings: []string{"the credentials of the nodes can delete and change the backups on this WebDAV target"}}},
		Keys: []*apiv1.BackupKeyState{{Recipient: "age1example", Holder: "alice", Due: true,
			Challenge: []byte("-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24=\n-----END AGE ENCRYPTED FILE-----\n")},
			{Recipient: "age1other", Holder: "bob", Challenge: []byte("<b>not an armor</b>")}}}, nil
}

func (f *fake) BackupTargetOp(_ context.Context, t *raftv1.BackupTarget, secret []byte) (*raftv1.Operation, error) {
	if t.GetKind() != "spool" && len(secret) == 0 {
		return nil, errors.New("admin: a remote target needs its secret")
	}
	t.Id = "bkt_new"
	if len(secret) > 0 {
		t.SealedSecret = []byte("sealed")
	}
	return admin.Op(&raftv1.SetBackupTarget{Target: t}), nil
}

func (f *fake) RunBackup(context.Context) error { f.backupRuns++; return nil }

func (f *fake) WebhookOp(_ context.Context, url string, events []string, secret []byte) (*raftv1.Operation, error) {
	if len(secret) < 16 {
		return nil, errors.New("admin: the secret of the webhook needs at least 16 bytes")
	}
	return admin.Op(&raftv1.SetWebhook{Url: url, Events: events, SealedSecret: []byte("sealed")}), nil
}

func (f *fake) SendLeave(_ context.Context, text string) (bool, error) {
	f.record("left " + text)
	return text == "MGL1:old", nil
}

func (f *fake) CloseTunnel(_ context.Context, peer string, all bool) ([]string, error) {
	f.closedTunnels = append(f.closedTunnels, fmt.Sprintf("%s %v", peer, all))
	if all {
		return []string{"phone.bob"}, nil
	}
	return []string{peer}, nil
}

// TestIdleStopWithoutCookie (S-39, SR-2026-12-02): requests without the cookie (another local user, a script of a web
// page) do not keep the GUI open; only a request with a valid cookie or secret is a use.
func TestIdleStopWithoutCookie(t *testing.T) {
	s, err := New(&fake{now: time.Now}, Options{IdleStop: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ls) }()
	go func() {
		for ctx.Err() == nil {
			if resp, err := http.Get(s.URL() + "device"); err == nil {
				resp.Body.Close()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("requests without the cookie kept the GUI open")
	}
}

func opList(op *raftv1.Operation) []*raftv1.Operation {
	if op == nil {
		return nil
	}
	return []*raftv1.Operation{op}
}

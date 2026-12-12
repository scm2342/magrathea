package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/edge"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidctest"
)

// TestEdgeRelay (release 0.22, plan 32 §4.3): after the attachment, the credential node publishes the bundle to the
// edge (pinned TLS key) and polls it; the edge serves the discovery entry and relays a request to the node.
func TestEdgeRelay(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()

	cfg, err := edgeConfig(hex.EncodeToString(e.net.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	ed, err := edge.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := ed.RelayHandler()
	ts := httptest.NewTLSServer(relay)
	defer ts.Close()
	spki := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/home",
		RelayUrl: ts.URL, Spki: spki[:]})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "http://join.example.org/n/home"})); !res.Rejected() {
		t.Error("an attachment over HTTP")
	}
	e.srv.reconcileEdges(ctx)
	public := ed.PublicHandler()
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "join.example.org"
		w := httptest.NewRecorder()
		public.ServeHTTP(w, r)
		return w
	}
	var doc edge.Discovery
	for i := 0; i < 100; i++ {
		w := get("/n/home/.well-known/magrathea")
		if w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &doc) == nil && len(doc.Networks) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(doc.Networks) != 1 || !strings.HasPrefix(doc.Networks[0].Descriptor, "MGJ1:") || doc.Networks[0].Display != "home" {
		t.Fatalf("the discovery entry: %+v", doc)
	}
	// A request through the relay: the node answers (a callback without a code).
	if w := get("/n/home/oidc/callback?state=x"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "no code") {
		t.Errorf("the relay: %d %s", w.Code, w.Body)
	}
	// The detach stops the relay.
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/home", Remove: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.reconcileEdges(ctx)
	e.srv.edges.mu.Lock()
	n := len(e.srv.edges.running)
	e.srv.edges.mu.Unlock()
	if n != 0 {
		t.Errorf("%d relays after the detach", n)
	}
}

func edgeConfig(fp string) (*edge.Config, error) {
	return edge.ParseConfig([]byte(`
tls:
  mode: proxy
hosts:
  - name: join.example.org
networks:
  - host: join.example.org
    network: home
    fingerprint: ` + fp + `
limits:
  answer_wait: 30s # the full check runs under load (12 s once)
`))
}

// TestEdgeOidc (release 0.22, plan 32 §12.3): the flow web of an enrollment through the edge (the redirect to the
// edge, the code in the state, the poll of the frontend), and a back-channel logout (the signature, a replay, the
// end of the sessions).
func TestEdgeOidc(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	ip := oidctest.New("mg")
	defer ip.Close()
	cfg, err := edgeConfig(hex.EncodeToString(e.net.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	ed, err := edge.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(ed.RelayHandler())
	defer ts.Close()
	spki := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
	idp := mustID(ids.Idp)
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: ip.Issuer, InsecureHttp: true, KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "web", ClientId: "mg",
			Auth: "none"}}}), op(&raftv1.SetIdentityRules{Text: "enroll corp mode auto\n"}),
		op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/home", RelayUrl: ts.URL, Spki: spki[:]})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.reconcileEdges(ctx)
	public := ed.PublicHandler()
	browse := func(method, target string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Host = "join.example.org"
		if body != "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		public.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < 100 && browse(http.MethodGet, "/n/home/.well-known/magrathea", "").Code != http.StatusOK; i++ {
		time.Sleep(50 * time.Millisecond)
	}

	// The enrollment with the flow web.
	ip.Subject = "sub-web"
	req, _, _ := e.enrollRequest("", "web-pc", func(b *apiv1.EnrollBody) { b.TokenHash, b.Idp = nil, "corp" })
	c := e.enrollClient()
	begin, err := c.BeginOidcEnroll(ctx, connect.NewRequest(&apiv1.BeginOidcEnrollRequest{Body: req.GetBody(), Flow: "web"}))
	if err != nil {
		t.Fatal(err)
	}
	complete := func() (*apiv1.CompleteOidcEnrollResponse, error) {
		r, err := c.CompleteOidcEnroll(ctx, connect.NewRequest(&apiv1.CompleteOidcEnrollRequest{
			Challenge: begin.Msg.GetBegin().GetChallenge(), Body: req.GetBody()}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if r, err := complete(); err != nil || !r.GetPending() {
		t.Fatalf("before the browser: %v %v", r, err)
	}
	// The browser: the IdP redirects to the edge.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(begin.Msg.GetBegin().GetAuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host != "join.example.org" || loc.Path != "/n/home/oidc/callback" {
		t.Fatalf("the redirect: %v %v", resp.Header.Get("Location"), err)
	}
	if w := browse(http.MethodGet, loc.RequestURI(), ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "continues on your device") {
		t.Fatalf("the callback page: %d %s", w.Code, w.Body)
	}
	r, err := complete()
	if err != nil || r.GetPending() || r.GetEnrollment().GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE {
		t.Fatalf("the enrollment: %v %v", r, err)
	}

	// Back-channel logout: the sessions of the user end; a replay is refused; a forged token too.
	lt, err := ip.LogoutToken("sub-web", "jti-1")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"logout_token": {lt}}.Encode()
	if w := browse(http.MethodPost, "/n/home/oidc/backchannel-logout", form); w.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", w.Code, w.Body)
	}
	var after int64
	if err := e.state.QueryRow(`SELECT sessions_after_ms FROM users WHERE idp_key = 'sub-web'`).Scan(&after); err != nil || after == 0 {
		t.Errorf("the end of the sessions: %d %v", after, err)
	}
	if w := browse(http.MethodPost, "/n/home/oidc/backchannel-logout", form); w.Code != http.StatusBadRequest {
		t.Errorf("a replay: %d", w.Code)
	}
	forged := lt[:len(lt)-4] + "AAAA"
	if w := browse(http.MethodPost, "/n/home/oidc/backchannel-logout", url.Values{"logout_token": {forged}}.Encode()); w.Code != http.StatusBadRequest {
		t.Errorf("a forged token: %d", w.Code)
	}
}

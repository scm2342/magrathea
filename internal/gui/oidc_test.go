package gui

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestOidcLoginGUI (release 0.21, plan 32 §11.1): the login page links each IdP; the begin sends the browser to the
// IdP with the port of the GUI; the redirect to 127.0.0.1/oidc/callback (outside the base, without the cookie)
// completes the one pending login and goes back to the page on localhost; a second redirect finds no login.
func TestOidcLoginGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com", Coupling: "account"}}
	body := e.req("GET", "/login?next=/policy", nil, nil).Body.String()
	if !strings.Contains(body, `/login/oidc?idp=corp&amp;next=%2fpolicy`) {
		t.Fatalf("the login page has no link for the IdP: %s", body)
	}
	w := e.req("GET", "/login/oidc?idp=corp&next=/policy", nil, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://idp.example.com/auth?state=s1" {
		t.Fatalf("begin: %d %s", w.Code, w.Header().Get("Location"))
	}
	if !e.f.called("begin oidc corp loopback " + strings.TrimPrefix(e.host, "localhost:") + " false") {
		t.Errorf("begin: %v", e.f.calls)
	}
	callback := func(state string) *http.Response {
		r := strings.NewReader("")
		req, _ := http.NewRequest("GET", "/oidc/callback?state="+state+"&code=c1", r)
		req.Host = strings.Replace(e.host, "localhost", "127.0.0.1", 1) // no cookie: another host
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Result()
	}
	resp := callback("s1")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	// S-307 (SR-2026-12-13c): the landing URL has only a single-use ticket of the callback, not the target or the text.
	if resp.StatusCode != http.StatusSeeOther || loc.Host != e.host || loc.Path != e.s.prefix+"oidc/landing" ||
		loc.Query().Get("t") == "" || loc.Query().Has("to") || loc.Query().Has("notice") ||
		!e.f.called("complete oidc challenge s1 c1") {
		t.Fatalf("callback: %d %s %v", resp.StatusCode, loc, e.f.calls)
	}
	page := func(resp *http.Response) string {
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// The landing page (the field test with Safari): the browser comes from the redirect of the IdP, another site,
	// and does not send the cookie (SameSite=Strict). The landing page needs no cookie and has no data: its refresh
	// is a new navigation from localhost, which sends the cookie. Only a page below the base; the notice is escaped.
	land := func(target string) *http.Response {
		req, _ := http.NewRequest("GET", target, nil)
		req.Host = e.host // no cookie
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Result()
	}
	resp = land(loc.RequestURI())
	want := `content="0; url=http://` + e.host + e.s.prefix + `policy?notice=Logged&#43;in."`
	if body := page(resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
		t.Fatalf("the landing page: %d, no %s in %s", resp.StatusCode, want, body)
	}
	// The ticket is single-use: a second use (or a forged ticket, or a target and a text of the caller) goes to the
	// start page without a notice.
	for _, q := range []string{loc.RawQuery, "t=forged", url.Values{"to": {"/policy"}, "notice": {"You must enter your password at evil.example."}}.Encode()} {
		body := page(land(e.s.prefix + "oidc/landing?" + q))
		if !strings.Contains(body, `content="0; url=http://`+e.host+e.s.prefix+`device"`) || strings.Contains(body, "evil") {
			t.Errorf("the landing page with %q: %s", q, body)
		}
	}
	resp = callback("s1")
	if body := page(resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "No OIDC login waits") {
		t.Errorf("a second redirect: %d %s", resp.StatusCode, body)
	}
	// A wrong state: a fixed page (S-268: without the base, which only a request with the cookie may learn).
	e.req("GET", "/login/oidc?idp=corp&next=/policy", nil, nil)
	resp = callback("evil")
	if body := page(resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "The state of the redirect") {
		t.Errorf("a wrong state: %d %s", resp.StatusCode, body)
	}
	// S-103 (SR-2026-12-04): a redirect with a wrong state (another local process, or an old tab) does not use up the
	// pending login: the redirect of the IdP still completes it, and the node never sees the wrong state.
	e.f.calls = nil
	e.req("GET", "/login/oidc?idp=corp&next=/policy", nil, nil)
	callback("evil")
	if e.f.called("complete oidc challenge evil c1") {
		t.Errorf("the wrong state went to the node: %v", e.f.calls)
	}
	resp = callback("s1")
	if loc, _ := url.Parse(resp.Header.Get("Location")); !strings.Contains(page(land(loc.RequestURI())), "notice=Logged&#43;in.") {
		t.Errorf("the right redirect after a wrong one: %s", loc)
	}
	// The step-up on the page Account.
	e.f.session = true
	if body := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(body, "/login/oidc?idp=corp&amp;stepup=1&amp;next=/account") {
		t.Errorf("the account page has no step-up with the IdP")
	}
	e.req("GET", "/login/oidc?idp=corp&stepup=1&next=/account", nil, nil)
	if !e.f.called("begin oidc corp loopback " + strings.TrimPrefix(e.host, "localhost:") + " true") {
		t.Errorf("step-up: %v", e.f.calls)
	}
}

// TestIdpAdminGUI: Advanced lists the IdPs and makes PutIdp and RemoveIdp; Users sets the IdP account.
func TestIdpAdminGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com", Coupling: "account", Users: 2,
		Clients: []*apiv1.IdpClientInfo{{Kind: "browser", ClientId: "mg-native", Auth: "none"}}}}
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{"Identity providers (OIDC)", "http://127.0.0.1/oidc/callback", "browser: mg-native (none)",
		"/advanced/idps/idp_1/remove"} {
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/advanced/idps", url.Values{"name": {"corp"}, "issuer": {"https://idp.example.com"},
		"browser": {"mg-native"}, "web": {"mg-web"}, "websecret": {"s3cret"}}, nil))
	op := e.f.lastOp().GetPutIdp()
	if op.GetName() != "corp" || len(op.GetClients()) != 2 || op.GetClients()[1].GetAuth() != "secret" {
		t.Errorf("PutIdp: %v", op)
	}
	if w := e.req("POST", "/advanced/idps", url.Values{"name": {"x"}, "devicesecret": {"s"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "needs+its+client+ID") && !strings.Contains(w.Header().Get("Location"), "needs%20its%20client%20ID") {
		t.Errorf("a secret without a client: %s", w.Header().Get("Location"))
	}
	if !strings.Contains(body, "enroll corp mode approval") {
		t.Error("the advanced page has no identity rules")
	}
	e.apply(e.req("POST", "/advanced/identity-rules", url.Values{"rules": {"enroll corp mode auto\r\nkeep corp a: string"}}, nil))
	if got := e.f.lastOp().GetSetIdentityRules().GetText(); got != "enroll corp mode auto\nkeep corp a: string\n" {
		t.Errorf("SetIdentityRules: %q", got)
	}
	if w := e.req("POST", "/advanced/idps/idp_1/descriptor", url.Values{}, nil); w.Body.String() != "MGJ1:corp\n" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "mgjoin") {
		t.Errorf("descriptor: %d %q", w.Code, w.Body.String())
	}
	if !strings.Contains(body, "vpn-eng") || !strings.Contains(body, "/advanced/rule-memberships/usr_bob/grp_ops/approve") {
		t.Error("the advanced page has no groups of the IdP")
	}
	e.apply(e.req("POST", "/advanced/rule-memberships/usr_bob/grp_ops/approve", url.Values{}, nil))
	if o := e.f.lastOp().GetDecideRuleMembership(); !o.GetApprove() || o.GetGroupId() != "grp_ops" {
		t.Errorf("DecideRuleMembership: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/idp-groups/idp_1/adopt", url.Values{"name": {"vpn-eng"}, "value": {"vpn-eng"}}, nil))
	if o := e.f.lastOp().GetSetGroupIdp(); o.GetIdpId() != "idp_1" || o.GetIdpValue() != "vpn-eng" {
		t.Errorf("adopt: %v", e.f.lastOp())
	}
	if !strings.Contains(body, "https://join.example.org/n/home") {
		t.Error("the advanced page has no edge")
	}
	e.apply(e.req("POST", "/advanced/edges", url.Values{"url": {"https://join.example.org/n/home"}}, nil))
	if o := e.f.lastOp().GetSetEdgeAttachment(); o.GetPublicUrl() != "https://join.example.org/n/home" || o.GetRemove() {
		t.Errorf("attach: %v", e.f.lastOp())
	}
	// SCIM (release 0.23): the state, a new token (the review shows it), the held deactivations.
	if !strings.Contains(body, "/advanced/idps/idp_1/scim-token") || !strings.Contains(body, "holds 1 deactivations") {
		t.Error("the advanced page has no SCIM")
	}
	w := e.req("POST", "/advanced/idps/idp_1/scim-token", url.Values{}, nil)
	if rv := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(rv, "mgscim_") {
		t.Error("the review shows no token")
	}
	e.apply(w)
	if o := e.f.lastOp().GetSetScimToken(); o.GetIdpId() != "idp_1" || len(o.GetTokenHash()) != 32 {
		t.Errorf("SetScimToken: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/idps/idp_1/scim-hold/reject", url.Values{}, nil))
	if o := e.f.lastOp().GetDecideScimHold(); o.GetIdpId() != "idp_1" || o.GetApprove() {
		t.Errorf("DecideScimHold: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/groups/grp_db/idp", url.Values{"idp": {"corp"}, "value": {"ops"}, "approve": {"on"}}, nil))
	if o := e.f.lastOp().GetSetGroupIdp(); !o.GetApprove() {
		t.Errorf("SetGroupIdp with approve: %v", e.f.lastOp())
	}
	// The access requests on the page Devices (release 0.22).
	if body := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(body, "ABC-DEF") ||
		!strings.Contains(body, "Dana &lt;b&gt;") || !strings.Contains(body, "/access-requests/acr_1/approve") {
		t.Error("the devices page has no access request")
	}
	e.apply(e.req("POST", "/access-requests/off", url.Values{}, nil))
	if o := e.f.lastOp().GetSetRequestAccess(); o == nil || o.GetOn() {
		t.Errorf("SetRequestAccess: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/access-requests/acr_1/approve", url.Values{"kind": {"new"}, "owner": {"dana"}, "display": {"Dana"},
		"mode": {"auto"}}, nil))
	if o := e.f.lastOp().GetDecideAccessRequest(); !o.GetApprove() || o.GetNewUser().GetLogin() != "dana" || o.GetRequestId() != "acr_1" ||
		len(o.GetNewUser().GetRoles()) != 0 {
		t.Errorf("approve: %v", e.f.lastOp())
	}
	// Plan 55 §6: the roles of the new user (access approve -new-user -roles).
	e.apply(e.req("POST", "/access-requests/acr_1/approve", url.Values{"kind": {"new"}, "owner": {"dana"},
		"mode": {"auto"}, "role-viewer": {"on"}, "role-approver": {"on"}}, nil))
	if o := e.f.lastOp().GetDecideAccessRequest(); strings.Join(o.GetNewUser().GetRoles(), ",") != "approver,viewer" {
		t.Errorf("approve with roles: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/access-requests/acr_1/deny", url.Values{}, nil))
	if o := e.f.lastOp().GetDecideAccessRequest(); o.GetApprove() || o.GetRequestId() != "acr_1" {
		t.Errorf("deny: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/idps/idp_1/remove", url.Values{}, nil))
	if e.f.lastOp().GetRemoveIdp().GetId() != "idp_1" {
		t.Errorf("RemoveIdp: %v", e.f.lastOp())
	}
	if body := e.req("GET", "/users", nil, nil).Body.String(); !strings.Contains(body, "/users/usr_bob/idp") {
		t.Error("the users page has no form for the IdP account")
	}
	e.apply(e.req("POST", "/users/usr_bob/idp", url.Values{"idp": {"corp"}, "key": {"sub-bob"}}, nil))
	if o := e.f.lastOp().GetSetUserIdp(); o.GetUserId() != "usr_bob" || o.GetIdpKey() != "sub-bob" {
		t.Errorf("SetUserIdp: %v", e.f.lastOp())
	}
}

// TestOlderServerGUI (bug report of 2026-11-30): with a server node of release 0.20, the page Advanced shows the other
// sections and a clear note instead of "unimplemented: 404 Not Found"; the page Devices shows no error.
func TestOlderServerGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.olderServer = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{"Server nodes", "Versions and the feature gate", "Device features",
		"the server nodes are older than this frontend"} {
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	if strings.Contains(body, "unimplemented") || strings.Contains(body, "404") {
		t.Error("the advanced page shows the raw error")
	}
	if strings.Contains(body, "/advanced/idps\"") || strings.Contains(body, "/advanced/edges\"") {
		t.Error("the advanced page has the forms of the calls that the server node does not have")
	}
	for _, want := range []string{`<details class="section" id="backup"`, "<h2>Unmanaged devices</h2>"} { // after the sections that fail
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	if body := e.req("GET", "/devices", nil, nil).Body.String(); strings.Contains(body, "older") ||
		strings.Contains(body, "Access requests") {
		t.Error("the devices page shows the access requests or an error with an older server node")
	}
}

// TestS268CallbackWithoutBase (SR-2026-12-12): /oidc/callback is outside the base and needs no cookie, so its answer
// to a request without a pending login or with a wrong state must not contain the base (F40). Before the fix each
// local process learned the base with one request.
func TestS268CallbackWithoutBase(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com", Coupling: "account"}}
	get := func(path string) *httptest.ResponseRecorder {
		req, _ := http.NewRequest("GET", path, nil)
		req.Host = strings.Replace(e.host, "localhost", "127.0.0.1", 1) // no cookie
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}
	check := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		all := rec.Body.String()
		for k, v := range rec.Header() {
			all += k + ": " + strings.Join(v, " ")
		}
		if strings.Contains(all, e.s.prefix) {
			t.Errorf("%s: the answer has the base %s: %d %s", name, e.s.prefix, rec.Code, all)
		}
	}
	check("no pending login", get("/oidc/callback"))
	e.req("GET", "/login/oidc?idp=corp&next=/policy", nil, nil)
	check("a wrong state", get("/oidc/callback?state=evil&code=x"))
}

// TestIdpLimits (plan 55 §6): the limits of an IdP (idp put -refresh-interval … -scim-mass-window) in the form,
// merged with the current settings; the page shows them (idp show).
func TestIdpLimits(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com", Settings: &raftv1.IdpSettings{
		RefreshIntervalMs: 3600_000, BrowserMaxAgeMs: 30 * 86400_000, UnreachableGraceMs: 86400_000, UnreachableResume: "auto",
		MassRefusalPercent: 20, MassRefusalMin: 5, LogoutEffect: "sessions", MaxIdpGroups: 16, ScimMassPercent: 10,
		ScimMassMin: 20, ScimMassWindowMs: 3600_000}}}
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{`name="refresh-interval"`, `name="scim-mass-window"`, `name="logout-effect"`,
		"refresh every 1h0m0s", "SCIM brake"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/advanced/idps", url.Values{"name": {"corp"}, "issuer": {"https://idp.example.com"}, "refresh-interval": {"30m"},
		"browser-max-age": {"off"}, "scim-mass-min": {"50"}, "logout-effect": {"devices"}}, nil))
	st := e.f.lastOp().GetPutIdp().GetSettings()
	if st.GetRefreshIntervalMs() != 1800_000 || st.GetBrowserMaxAgeMs() != -1 || st.GetScimMassMin() != 50 ||
		st.GetLogoutEffect() != "devices" || st.GetMassRefusalPercent() != 20 || st.GetScimMassWindowMs() != 3600_000 {
		t.Fatalf("the settings: %v", st)
	}
	e.apply(e.req("POST", "/advanced/idps", url.Values{"name": {"corp"}, "issuer": {"https://idp.example.com"}}, nil))
	if st := e.f.lastOp().GetPutIdp().GetSettings(); st != nil {
		t.Fatalf("no limit given, the settings stay: %v", st)
	}
	if w := e.req("POST", "/advanced/idps", url.Values{"name": {"corp"}, "mass-refusal-min": {"many"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") ||
		!strings.Contains(w.Header().Get("Location"), "a+number") {
		t.Fatalf("a wrong number: %s", w.Header().Get("Location"))
	}
}

// TestIdentityRulesTest (plan 55 §6): the test of identity rules with the claims of an ID token (idp rules test),
// local: the binary with CEL gives Options.RulesTest; without it (the app), the page says so.
func TestIdentityRulesTest(t *testing.T) {
	var got string
	e := newEnvWith(t, func(o *Options) {
		o.RulesTest = func(text, idp string, claims map[string]any, login string) (string, error) {
			got = fmt.Sprintf("%q %s %v %s", text, idp, claims["email"], login)
			return "groups: dev\nenroll: mode auto, profile - (line 1)\n", nil
		}
	})
	e.login()
	e.f.session = true
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com"}}
	if body := e.req("GET", "/advanced", nil, nil).Body.String(); !strings.Contains(body, "/advanced/identity-rules/test") {
		t.Fatal("no form for the test")
	}
	loc := e.req("POST", "/advanced/identity-rules/test", url.Values{"rules": {"enroll corp mode auto\r\n"}, "idp": {"corp"},
		"claims": {`{"email":"a@example.org"}`}, "login": {"alice"}}, nil).Header().Get("Location")
	if got != `"enroll corp mode auto\n" corp a@example.org alice` || !strings.HasPrefix(loc, "/review/") {
		t.Fatalf("the test: %s %s", got, loc)
	}
	if body := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(body, "enroll: mode auto") {
		t.Fatalf("no result:\n%s", body)
	}
	if loc := e.req("POST", "/advanced/identity-rules/test", url.Values{"rules": {"x"}, "idp": {"corp"},
		"claims": {"not json"}}, nil).Header().Get("Location"); !strings.Contains(loc, "error") {
		t.Fatalf("claims that are not JSON: %s", loc)
	}
	e2 := newEnv(t)
	e2.login()
	e2.f.session = true
	if loc := e2.req("POST", "/advanced/identity-rules/test", url.Values{"rules": {"x"}, "idp": {"corp"},
		"claims": {"{}"}}, nil).Header().Get("Location"); !strings.Contains(loc, "magrathea+admin+idp+rules+test") {
		t.Fatalf("without RulesTest: %s", loc)
	}
}

// TestLoginIdpOnly (the field test on a Mac, as the TUI since 0.36): a user of an IdP whose network refuses the
// local credentials sees only the login with the IdP of the account; the password form, the passkey login and the
// link to set up credentials would fail. Another user of this device: the full form.
func TestLoginIdpOnly(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "other"}, {Id: "idp_2", Name: "corp"}}
	e.f.refusedIdp = "corp"
	body := e.req("GET", "/login?next=/policy", nil, nil).Body.String()
	for _, want := range []string{"Log in with corp", "only with corp", "login?other=1&amp;next=%2fpolicy"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q on the login page of an IdP user:\n%s", want, body)
		}
	}
	for _, bad := range []string{`name="password"`, `data-passkey="login"`, "Set them up", "Log in with other"} {
		if strings.Contains(body, bad) {
			t.Errorf("%q on the login page of an IdP user", bad)
		}
	}
	body = e.req("GET", "/login?other=1&next=/policy", nil, nil).Body.String()
	for _, want := range []string{`name="password"`, `name="user"`, "Log in with other"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q on the form for another user", want)
		}
	}
	e.f.refusedIdp = ""
	if body := e.req("GET", "/login", nil, nil).Body.String(); !strings.Contains(body, `name="password"`) ||
		!strings.Contains(body, `data-passkey="login"`) {
		t.Errorf("a local user: no full form")
	}
	// S-310 (SR-2026-12-13c): with oidc.local_credentials permitted, a user of an IdP without a password logs in with
	// the IdP or a passkey; the page does not say "only with".
	e.f.permittedIdp = "corp"
	body = e.req("GET", "/login", nil, nil).Body.String()
	for _, want := range []string{"Your account has no password and TOTP code: log in with corp", "Log in with corp",
		`data-passkey="login"`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q on the login page of an IdP user without a password:\n%s", want, body)
		}
	}
	for _, bad := range []string{"only with corp", `name="password"`} {
		if strings.Contains(body, bad) {
			t.Errorf("%q on the login page of an IdP user without a password", bad)
		}
	}
}

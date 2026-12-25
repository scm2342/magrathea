package gui

import (
	"html"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// The tests of the GUI review of release 0.54 (groups E and G): the texts of the pages.

// TestCredentialsTexts (R1 M5, M8, L5, L6): the error of a short password has no package prefix; the result names
// what changed; a user with a session gets no "Log in" link; the page Account links to Credentials once; the login
// form has the login of the user as the value, not "(empty: alice)".
func TestCredentialsTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.noCredentials = true
	loc := e.req("POST", "/credentials/start", url.Values{"password": {"short"}, "password2": {"short"}}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); strings.Contains(q.Query().Get("error"), "credential:") ||
		!strings.Contains(q.Query().Get("error"), "The password needs at least") {
		t.Errorf("the error of a short password: %s", loc)
	}
	e.f.noCredentials, e.f.session = false, true
	b := e.req("POST", "/credentials/recovery", url.Values{}, nil).Body.String()
	if !strings.Contains(b, "New recovery codes are set: the old ones do not work any more.") ||
		strings.Contains(b, "The credentials are set.") || strings.Contains(b, `href="/login?next=/device"`) {
		t.Errorf("the result of new recovery codes:\n%s", b)
	}
	b = e.req("POST", "/credentials/password", url.Values{"password": {"a long password 1"}, "password2": {"a long password 1"}}, nil).Body.String()
	if !strings.Contains(b, "The password is changed.") {
		t.Error("the result of a new password")
	}
	if b := e.req("GET", "/account", nil, nil).Body.String(); strings.Count(b, `href="/credentials"`) != 1 {
		t.Errorf("the account page links to Credentials %d times", strings.Count(b, `href="/credentials"`))
	}
	b = e.req("GET", "/login", nil, nil).Body.String()
	if strings.Contains(b, "(empty: ") || !strings.Contains(b, `name="user" value="alice"`) {
		t.Error("the user field of the login")
	}
}

// TestDeviceTexts (R1 M9, M10, L1): "Reconnect" names the peer, not only its address; the exit node has words, not
// "none: not selected" and "(mode optional, selection default)"; the scopes of a service consent say what no
// selection means.
func TestDeviceTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	loc := e.req("POST", "/device/tunnel", url.Values{"peer": {"10.87.0.1"}}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); !strings.Contains(q.Query().Get("notice"), "Closed: n1 (10.87.0.1).") {
		t.Errorf("the notice of a reconnect: %s", loc)
	}
	b := e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"In use: none (not selected)", "An exit node is optional; your selection: the default of the network.",
		"Scopes (no selection: only the state)"} {
		if !strings.Contains(b, want) {
			t.Errorf("the device page has no %q", want)
		}
	}
	for _, bad := range []string{"none: not selected", "(mode optional", "(none: state)"} {
		if strings.Contains(b, bad) {
			t.Errorf("the device page has %q", bad)
		}
	}
}

// TestNetworkOptionValues (R1 M2, R3 M8): the page Debug shows the current value of the switch of the network, with
// the label before the select; the page Audit shows the current retention in words.
func TestNetworkOptionValues(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/debug", nil, nil).Body.String()
	if !strings.Contains(b, "Debug sessions in the network: <strong>on</strong>") ||
		!strings.Contains(b, `<label>Debug sessions in the network <select name="on"`) {
		t.Errorf("the debug settings:\n%s", b)
	}
	b = e.req("GET", "/audit", nil, nil).Body.String()
	if !strings.Contains(b, "The audit events stay for 365 days.") || strings.Contains(b, "less than 365 is high") {
		t.Errorf("the retention on the page Audit:\n%s", b)
	}
}

// TestNoDeviceTexts (R1 M6): the error of an unknown device quotes the name and says that nothing changed.
func TestNoDeviceTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	loc := e.req("POST", "/reports/service", url.Values{"device": {"example"}, "on": {"on"}}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); !strings.Contains(q.Query().Get("error"), `no device has the name "example"; nothing changed.`) {
		t.Errorf("the error of an unknown device: %s", loc)
	}
	loc = e.req("POST", "/devices/dev_none/revoke", url.Values{}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); !strings.Contains(q.Query().Get("error"), `no device has the ID "dev_none"`) {
		t.Errorf("the error of an unknown device ID: %s", loc)
	}
}

// TestListTexts (R2 M1, M2, M3, M4, M6, M7, M8, L2; R3 M7): the texts and the actions of the lists.
func TestListTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.idleService, e.f.revoked = true, true, true
	b := e.req("GET", "/devices?open=dev_laptop", nil, nil).Body.String()
	if strings.Contains(b, "()") || !strings.Contains(b, "Effective: idle off, confirmation off") {
		t.Error("the effective limits of laptop have empty brackets")
	}
	if strings.Contains(b, "1 revoked devices") || !strings.Contains(b, "1 revoked device is not shown.") {
		t.Error("the plural of the hidden revoked devices")
	}
	b = e.req("GET", "/devices?open=dev_phone", nil, nil).Body.String()
	if strings.Contains(b, "/devices/dev_phone/revoke") || !strings.Contains(b, "/devices/dev_phone/reject") {
		t.Error("a waiting device has Revoke next to Reject")
	}
	b = e.req("GET", "/devices?open=dev_srv", nil, nil).Body.String()
	if strings.Contains(b, "-1ms") || !strings.Contains(b, "<dt>own idle</dt><dd>inherit</dd>") {
		t.Error("the own idle limit -1 in the fields")
	}
	b = e.req("GET", "/devices?open=gitlab.laptop", nil, nil).Body.String()
	if !strings.Contains(b, "Its actions are on the page") {
		t.Error("the panel of a service identity is empty")
	}
	b = e.req("GET", "/certificates?open=nod_n1", nil, nil).Body.String()
	if !strings.Contains(b, "2 h: ends in less than 24 hours") || strings.Contains(b, "<dt>groups</dt>") ||
		!strings.Contains(b, "<dt>valid until</dt>") {
		t.Errorf("the certificate row of n1:\n%s", b)
	}
	b = e.req("GET", "/audit", nil, nil).Body.String()
	if strings.Contains(b, "<td>alert.login_failed</td>") || !strings.Contains(b, "<td>Alert: login failed</td>") {
		t.Error("the raw action of an audit event")
	}
	w := e.req("POST", "/dns", url.Values{"name": {"wiki"}, "type": {"A"}, "value": {"10.87.0.9"}, "ttl": {"300"}}, nil)
	if b := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(b, "Add the DNS record wiki A 10.87.0.9 (TTL 300 s)") {
		t.Errorf("the review of a DNS record:\n%s", b)
	}
}

// TestPolicyAndChangesTexts (R3 M5, M6, M10, L3): the policy editor has a label and the hint before the buttons;
// an unchanged policy is an information, not a success; the page Changes explains its words.
func TestPolicyAndChangesTexts(t *testing.T) {
	e := richEnv(t)
	b := e.req("GET", "/policy/edit", nil, nil).Body.String()
	if !strings.Contains(b, `<label for="policy-text">The policy text</label>`) || !strings.Contains(b, `id="policy-text"`) ||
		strings.Contains(b, "reachability diff") || strings.Index(b, "Nothing changes before you apply it") > strings.Index(b, "Review the change …") {
		t.Errorf("the policy editor:\n%s", b)
	}
	cur := e.req("GET", "/policy", nil, nil).Body.String()
	text := cur[strings.Index(cur, `<pre class="policy">`)+len(`<pre class="policy">`):]
	text = html.UnescapeString(text[:strings.Index(text, "</pre>")])
	loc := e.req("POST", "/policy/edit", url.Values{"text": {text}}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); q.Query().Get("info") != "The policy did not change." {
		t.Errorf("an unchanged policy: %s", loc)
	}
	b = e.req("GET", "/changes", nil, nil).Body.String()
	for _, bad := range []string{"four-eyes", "hash chain", ">Rebase<"} {
		if strings.Contains(b, bad) {
			t.Errorf("the page Changes has %q", bad)
		}
	}
	for _, want := range []string{"the approval of a second owner or admin", "The revisions link to each other",
		"Propose again</button>", "The staged rollout of revision"} {
		if !strings.Contains(b, want) {
			t.Errorf("the page Changes has no %q", want)
		}
	}
}

// TestAdvancedTexts (R4 M9, M10, M14, M15, L5, L7, L8): labels in words, not oidc.role_device or flag names; the
// enums of the IdP limits as selects; the test of the rules only when this binary can run it; no "-" for a value
// that is not set; the forms of the approval requirements in one folded group.
func TestAdvancedTexts(t *testing.T) {
	e := richEnv(t)
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp", Issuer: "https://idp.example.com"}}
	b := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, bad := range []string{"<label>oidc.role_device", "<label>oidc.local_credentials", "<label>user.login",
		"refresh-interval: the refresh", "/advanced/identity-rules/test", ": -</summary>", "Credential node on",
		"at least 16 characters", ">Issue (after an approval)<"} {
		if strings.Contains(b, bad) {
			t.Errorf("Advanced has %q", bad)
		}
	}
	for _, want := range []string{`<select name="logout-effect">`, `<select name="unreachable-resume">`,
		"The test of the rules needs the magrathea binary", "<summary>Change the requirements of a risk class</summary>",
		"Make it a credential node", "at least 16 bytes"} {
		if !strings.Contains(b, want) {
			t.Errorf("Advanced has no %q", want)
		}
	}
}

// TestPeopleTexts (R2 M12, L6, L7, L9, L11; R3 L11): the lapse of an IdP account is in the state of the user; the
// user panel has the destructive actions last; an empty name is "-"; the member count says users and devices; the
// notes of the reviews say the next step; an empty field shows "-".
func TestPeopleTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.bobLapse = true, "the IdP refused the refresh"
	b := e.req("GET", "/users?open=usr_bob", nil, nil).Body.String()
	if !strings.Contains(b, `<span class="state-note">IdP account lapsed: the IdP refused the refresh</span>`) {
		t.Error("the lapse of bob is not in the state")
	}
	if strings.Index(b, "/users/usr_bob/remove\"") < strings.Index(b, "/users/usr_bob/roles") {
		t.Error("Remove comes before the roles")
	}
	if !strings.Contains(b, "<td>-</td>") {
		t.Error("an empty display name is not -")
	}
	if b := e.req("GET", "/groups", nil, nil).Body.String(); !strings.Contains(b, "<td>1 user, 1 device</td>") {
		t.Error("the member count of dev")
	}
	w := e.req("POST", "/groups", url.Values{"name": {"ops"}}, nil)
	if b := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(b, "The policy uses it as group:ops.") {
		t.Errorf("the note of a new group:\n%s", b)
	}
	w = e.req("POST", "/limits/dev_laptop", url.Values{"idle": {""}, "confirm": {""}, "name": {"laptop"}}, nil)
	if b := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(b, "uses the limit of its user or profile") {
		t.Errorf("the note of the limits:\n%s", b)
	}
}

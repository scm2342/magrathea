package gui

import (
	"cmp"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"regexp"
	"strings"
	"testing"
)

// richEnv is a logged-in owner with a step-up and the optional parts of the pages (as the gallery).
func richEnv(t *testing.T) *env {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.stepUp = e.now.Add(1e12)
	e.f.offlineRoot, e.f.unmanaged, e.f.restricted, e.f.revoked, e.f.idleService, e.f.halted = true, true, true, true, true, true
	return e
}

// guiPages are the pages without parameters of the GUI.
var guiPages = []string{"/device", "/account", "/documents", "/credentials", "/dashboard", "/devices", "/topology",
	"/policy", "/dns", "/routes", "/exits", "/users", "/groups", "/profiles", "/invitations", "/changes", "/certificates",
	"/audit", "/settings", "/config", "/advanced", "/debug"}

// historyRef is a reference to the history or the design in a text for the users: a release, a plan, a question,
// a finding or an ADR.
var historyRef = regexp.MustCompile(`releases? 0\.[0-9]+|plans?/? ?[0-9]+|question [0-9]+|\bS-[0-9]+|ADR-[0-9]+|IDEA-[0-9]+`)

// TestNoHistoryInTexts: the pages do not name releases, plans, questions or findings. A version stays only where
// the reader compares it with the versions in the network (the feature gate, the start of the limits).
func TestNoHistoryInTexts(t *testing.T) {
	e := richEnv(t)
	// No other exception: a text of a package that the CLI and the TUI share (the catalogue of the client settings)
	// has no reference either (GUI review 0.54, R2 M9).
	allowed := []string{"Enabled after the base of release 0.15.0", "when all server nodes have\nrelease 0.28"}
	for _, p := range guiPages {
		w := e.req("GET", p, nil, nil)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", p, w.Code)
			continue
		}
		b := w.Body.String()
		for _, a := range allowed {
			b = strings.ReplaceAll(b, a, "")
		}
		for _, m := range historyRef.FindAllStringIndex(b, -1) {
			t.Errorf("%s: %q", p, b[max(0, m[0]-60):min(len(b), m[1]+20)])
		}
	}
}

var (
	postFormRe = regexp.MustCompile(`(?s)<form method="post" action="([^"]*)"[^>]*>(.*?)</form>`)
	inputRe    = regexp.MustCompile(`<input ([^>]*)>`)
	attrRe     = regexp.MustCompile(`([a-z-]+)(?:="([^"]*)")?`)
	selectRe   = regexp.MustCompile(`(?s)<select name="([^"]*)"[^>]*>(.*?)</select>`)
	optionRe   = regexp.MustCompile(`<option([^>]*)>([^<]*)`)
	textareaRe = regexp.MustCompile(`(?s)<textarea name="([^"]*)"[^>]*>(.*?)</textarea>`)
	buttonRe   = regexp.MustCompile(`(?s)<button([^>]*)>(.*?)</button>`)
	tagRe      = regexp.MustCompile(`<[^>]*>`)
)

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRe.FindAllStringSubmatch(s, -1) {
		m[a[1]] = html.UnescapeString(a[2])
	}
	return m
}

// dummy is a value for an empty field that the form requires (as the gallery).
func dummy(name string) string {
	switch name {
	case "request":
		return "MGN1:ABC"
	case "url":
		return "https://edge.example.org/n/home"
	case "secret", "password":
		return "0123456789abcdef0123"
	case "cidrs":
		return "192.168.2.0/24"
	case "host":
		return "laptop"
	case "owner", "login", "target":
		return "alice"
	case "text":
		return "MGL1:abc"
	case "value":
		return "10.0.0.9"
	case "pubkey":
		return "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nAA==\n-----END NEBULA X25519 PUBLIC KEY-----"
	}
	return "x1"
}

// formValues are the values that a browser sends for a form without changes, with dummy values in the empty
// required fields.
func formValues(body string) url.Values {
	v := url.Values{}
	for _, m := range inputRe.FindAllStringSubmatch(body, -1) {
		a := attrs(m[1])
		name, ok := a["name"]
		if !ok {
			continue
		}
		if t := a["type"]; t == "checkbox" || t == "radio" {
			if _, on := a["checked"]; on {
				v.Add(name, cmp.Or(a["value"], "on"))
			}
			continue
		}
		val := a["value"]
		if _, req := a["required"]; req && val == "" {
			val = dummy(name)
		}
		v.Add(name, val)
	}
	for _, m := range selectRe.FindAllStringSubmatch(body, -1) {
		var first, sel string
		for i, o := range optionRe.FindAllStringSubmatch(m[2], -1) {
			a := attrs(o[1])
			val, ok := a["value"]
			if !ok {
				val = html.UnescapeString(o[2])
			}
			if i == 0 {
				first = val
			}
			if _, s := a["selected"]; s {
				sel = val
			}
		}
		v.Set(m[1], cmp.Or(sel, first))
	}
	for _, m := range textareaRe.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], cmp.Or(html.UnescapeString(m[2]), dummy(m[1])))
	}
	return v
}

// TestReviewButtonsEndWithEllipsis: a button that opens a review says its action and ends with "…" (plan 67 B10,
// GUI-15: not only "Review"); a button that acts at once has no "…". The test sends each form of the pages and reads
// the answer.
func TestReviewButtonsEndWithEllipsis(t *testing.T) {
	e := richEnv(t)
	seen := map[string]bool{}
	for _, p := range guiPages {
		page := e.req("GET", p, nil, nil).Body.String()
		for _, f := range postFormRe.FindAllStringSubmatch(page, -1) {
			action := html.UnescapeString(f[1])
			for _, b := range buttonRe.FindAllStringSubmatch(f[2], -1) {
				a := attrs(b[1])
				if a["type"] == "button" || a["data-passkey"] != "" {
					continue
				}
				text := strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(b[2], ""))), " ")
				if seen[action+" "+text] {
					continue
				}
				seen[action+" "+text] = true
				form := formValues(f[2])
				if n := a["name"]; n != "" {
					form.Set(n, a["value"])
				}
				loc := e.req("POST", action, form, nil).Header().Get("Location")
				// A review asks for the decision; a result (for example a certificate) is on a review page too.
				review := strings.HasPrefix(loc, "/review/") &&
					strings.Contains(e.req("GET", loc, nil, nil).Body.String(), `value="apply"`)
				ellipsis := strings.HasSuffix(text, "…")
				switch {
				case review && !ellipsis:
					t.Errorf("%s: the button %q (%s) opens a review: it needs \"…\"", p, text, action)
				case !review && strings.HasSuffix(text, "…") && strings.Contains(loc, "notice="):
					t.Errorf("%s: the button %q (%s) acts at once: no \"…\"", p, text, action)
				}
			}
		}
	}
}

// TestRowToggleNames: the "Actions", "Details" and "Review" of a row name the row for a screen reader and for voice
// control; the visible text stays at the start.
func TestRowToggleNames(t *testing.T) {
	e := richEnv(t)
	for page, want := range map[string]string{
		"/devices":  `<summary>Actions<span class="sr"> for laptop</span></summary>`,
		"/audit":    `<summary>Details<span class="sr"> for `,
		"/advanced": `<summary>Actions<span class="sr"> for n2</span></summary>`,
		"/changes":  `<summary>Review<span class="sr"> change set chg_1</span></summary>`,
	} {
		if b := e.req("GET", page, nil, nil).Body.String(); !strings.Contains(b, want) {
			t.Errorf("%s has no %q", page, want)
		}
	}
	for _, page := range []string{"/devices", "/advanced", "/changes", "/audit", "/users", "/routes"} {
		if b := e.req("GET", page, nil, nil).Body.String(); regexp.MustCompile(`<summary>(Actions|Details|Review)</summary>`).MatchString(b) {
			t.Errorf("%s has a row toggle without the name of the row", page)
		}
	}
}

// TestConnectionInState: the card State at the top says connected or disconnected, also on a device that can not
// disconnect; the card Connection with its button follows the card State.
func TestConnectionInState(t *testing.T) {
	e := newEnv(t)
	e.login()
	state := func() string {
		b := e.req("GET", "/device", nil, nil).Body.String()
		i := strings.Index(b, `aria-label="State"`)
		j := strings.Index(b[max(i, 0):], "</section>")
		if i < 0 || j < 0 {
			t.Fatalf("no card State: %s", b)
		}
		return b[i : i+j]
	}
	if s := state(); !strings.Contains(s, `<dt>Connection</dt><dd><span class="badge b-ok">connected</span>`) {
		t.Errorf("an always-on device: %s", s)
	}
	e.f.status = func(st *localv1.GetStatusResponse) {
		st.DisconnectedMs, st.DisconnectedBy, st.NebulaRunning = 1_700_000_000_000, "alice", false
	}
	if s := state(); !strings.Contains(s, `<dt>Connection</dt><dd><span class="badge b-err">disconnected</span> by alice at`) {
		t.Errorf("a disconnected device: %s", s)
	}
	b := e.req("GET", "/device", nil, nil).Body.String()
	if i, j := strings.Index(b, `id="h-connection"`), strings.Index(b, `id="h-certs"`); i < 0 || i > j ||
		strings.Count(b, `name="connected" value="on"`) != 1 {
		t.Errorf("the card Connection is not after the card State, or it has more than one Connect: %s", b)
	}
}

// TestSwitchesShowTheirValue: an on/off control shows the current value and offers the other one; without a current
// value, the select has no preselected value.
func TestSwitchesShowTheirValue(t *testing.T) {
	e := richEnv(t)
	e.f.offlineRoot = false
	flat := func(p string) string {
		return strings.Join(strings.Fields(e.req("GET", p, nil, nil).Body.String()), " ")
	}
	b := flat("/advanced")
	for _, want := range []string{
		`<input type="hidden" name="on" value="off"> <p>The agreement of a second node on the configurations of the devices: on.</p>`,
		`<input type="hidden" name="on" value="off"> <p>The signers issue only with an entitlement that a majority of the voters signed (it protects with 2 or more voters): on.</p>`,
		"Strict outbound: off.",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("Advanced has no %q", want)
		}
	}
	e.f.agreementOff = true
	if b := flat("/advanced"); !strings.Contains(b, `<input type="hidden" name="on" value="on"> <p>The agreement of a second node on the configurations of the devices: off.</p>`) {
		t.Errorf("Advanced with the agreement off: %s", b)
	}
	if b := flat("/devices"); !strings.Contains(b, `<input type="hidden" name="strict" value="on"><p>Strict outbound: off.</p><button type="submit" class="secondary">Turn on …</button>`) {
		t.Errorf("Devices: the strict outbound of n1: %s", b)
	}
	if b := flat("/debug"); !strings.Contains(b, `<label>Debug sessions in the network <select name="on" required><option value="">(choose)</option>`) {
		t.Errorf("Debug: the select of the debug sessions: %s", b)
	}
	if loc := e.req("POST", "/debug/settings/allowed", url.Values{"on": {""}}, nil).Header().Get("Location"); !strings.Contains(loc, "error=") {
		t.Errorf("Debug sessions without a value: %s", loc)
	}
}

// TestAdvancedSections: the page Advanced has a contents list and a list of what needs attention at the top; each
// section folds, with a summary of its values; a section that needs attention is open; the warnings stay outside.
func TestAdvancedSections(t *testing.T) {
	e := richEnv(t)
	e.f.offlineRoot = false
	b := e.req("GET", "/advanced", nil, nil).Body.String()
	first := strings.Index(b, `<details class="section"`)
	if first < 0 {
		t.Fatalf("no sections: %s", b)
	}
	top := b[:first]
	for _, want := range []string{`<nav class="contents" aria-label="Sections of the page">`, `<a href="#cluster">Cluster</a>`,
		`<a href="#unmanaged">Unmanaged devices</a>`, "Needs attention", `<a href="#cluster">Recommendation: make n2 a voter</a>`,
		"These changes affect the whole network", "2 voters: no fault tolerance"} {
		if !strings.Contains(top, want) {
			t.Errorf("the top of Advanced has no %q", want)
		}
	}
	for _, want := range []string{`<details class="section" id="cluster" open>`, `<details class="section" id="edge">`,
		`<details class="section" id="backup"`, `<details class="section" id="approvals"`,
		`<summary><h2>Cluster</h2> <span class="note">voter management manual, target 3`,
		`<summary><h2>Device features</h2> <span class="note">quota 90 %`} {
		if !strings.Contains(b, want) {
			t.Errorf("Advanced has no %q", want)
		}
	}
	if h2, sections := strings.Count(b[first:], "<h2>"), strings.Count(b, `<details class="section"`); h2 != sections {
		t.Errorf("%d headings, %d sections: each section folds", h2, sections)
	}
}

// TestMessageBeforeAnchor: a page with an anchor (/advanced#approvals) gets the error or the notice in the query,
// before the anchor; else the browser takes it as a part of the anchor, and the page does not show it.
func TestMessageBeforeAnchor(t *testing.T) {
	e := richEnv(t)
	loc := e.req("POST", "/advanced/approvals", url.Values{"class": {"high"}, "approvers": {"9"}}, nil).Header().Get("Location")
	if !strings.HasPrefix(loc, "/advanced?error=") || !strings.HasSuffix(loc, "#approvals") {
		t.Errorf("the error of the approvals: %q", loc)
	}
	w := httptest.NewRecorder()
	redirect(w, httptest.NewRequest("POST", "/x", nil), "/advanced#backup", "done")
	if loc := w.Header().Get("Location"); loc != "/advanced?notice=done#backup" {
		t.Errorf("the notice: %q", loc)
	}
}

// TestClientSettingsTab: the tab of the client settings has the name of its page and of the guide.
func TestClientSettingsTab(t *testing.T) {
	e := richEnv(t)
	b := e.req("GET", "/settings", nil, nil).Body.String()
	if !strings.Contains(b, `aria-current="page">Client settings</a>`) || !strings.Contains(b, "<h1>Client settings</h1>") {
		t.Errorf("the tab or the title of the client settings: %s", b)
	}
}

// TestInvitationsNameTheControls: the page Invitations names the controls of the join tokens with the names that
// the other pages show.
func TestInvitationsNameTheControls(t *testing.T) {
	e := richEnv(t)
	b := strings.Join(strings.Fields(e.req("GET", "/invitations", nil, nil).Body.String()), " ")
	for _, want := range []string{`"Profiles and tokens" ("Make a join token")`, `"This device" ("Add a device")`} {
		if !strings.Contains(b, want) {
			t.Errorf("the page Invitations has no %q", want)
		}
	}
	if b := e.req("GET", "/profiles", nil, nil).Body.String(); !strings.Contains(b, "<summary>Make a join token</summary>") {
		t.Error("the page Profiles and tokens has no control \"Make a join token\"")
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b, "Add a device") {
		t.Error("the page This device has no control \"Add a device\"")
	}
}

// TestNoBareReviewButton (plan 67 B10, GUI-15): a button names its action ("Save the webhook …"), not only "Review".
func TestNoBareReviewButton(t *testing.T) {
	ents, err := files.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range ents {
		b, err := files.ReadFile("templates/" + en.Name())
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), `<button type="submit">Review</button>`); n > 0 {
			t.Errorf("%s has %d buttons \"Review\"", en.Name(), n)
		}
	}
}

package gui

import (
	"net/http"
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
	allowed := []string{"Enabled after the base of release 0.15.0", "when all server nodes have\nrelease 0.28",
		// The catalogue of the client settings (internal/settings) is shared with the CLI and the TUI.
		"(release 0.28, ADR-0060;"}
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

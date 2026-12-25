package gui

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// reviewButton is the apply button of a review page: its text and whether it is red.
var reviewButton = regexp.MustCompile(`<button type="submit" name="action" value="apply"( class="danger")?>([^<]*)</button>`)

// reviewOf opens the review of the answer w of an action and returns the page.
func (e *env) reviewOf(what string, method, path string, form url.Values) string {
	e.t.Helper()
	loc := e.req(method, path, form, nil).Header().Get("Location")
	if !strings.HasPrefix(loc, "/review/") {
		e.t.Fatalf("%s: no review: %s", what, loc)
	}
	return e.req("GET", loc, nil, nil).Body.String()
}

// TestReviewVerbs (GUI review 0.54 group A: R4 H1, R4 M1, R4 M2, R3 M1, R3 M2, R2 M5): each review names its verb
// (no "Apply" for a cancel); an own change that needs a second approver says Propose; the button is red for a danger
// verb and for the risk high or critical of the server, not by the first word of the title.
func TestReviewVerbs(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	button := func(what, body string) (string, bool) {
		t.Helper()
		m := reviewButton.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s: no button: %s", what, body)
		}
		return m[2], m[1] != ""
	}
	for _, c := range []struct {
		what, path string
		form       url.Values
		verb       string
		danger     bool
	}{
		{"cancel of a target", "/advanced/backup/target/bkt_1/cancel", nil, "Cancel", false},
		{"cancel of the recipients", "/advanced/backup/target/recipients/cancel", nil, "Cancel", false},
		{"cancel of a lowering", "/advanced/approvals/cancel", nil, "Cancel", false},
		{"remove a target", "/advanced/backup/target/bkt_1/remove", nil, "Remove", true},
		{"enable at once", "/advanced/features/enable", url.Values{"name": {"device/x"}}, "Enable at once", true},
		{"hold", "/advanced/features/hold", url.Values{"name": {"device/x"}}, "Hold", false},
		{"detach", "/advanced/edges/detach", url.Values{"url": {"https://edge.example.org"}}, "Detach", true},
		{"unmanaged off", "/advanced/unmanaged/gate", url.Values{"max": {"off"}}, "Turn off", false},
	} {
		b := e.reviewOf(c.what, "POST", c.path, c.form)
		if verb, danger := button(c.what, b); verb != c.verb || danger != c.danger {
			t.Errorf("%s: button %q red %v, want %q red %v", c.what, verb, danger, c.verb, c.danger)
		}
	}
	// The risk of the server: high is red, also for Hold and Cancel.
	e.f.risk = apiv1.RiskClass_RISK_CLASS_HIGH
	hold := url.Values{"name": {"device/x"}}
	for _, path := range []string{"/advanced/features/hold", "/advanced/backup/target/bkt_1/cancel"} {
		if _, danger := button(path, e.reviewOf(path, "POST", path, hold)); !danger {
			t.Errorf("%s with the risk high: not red", path)
		}
	}
	// A change that needs a second approver only becomes a proposal.
	e.f.risk, e.f.approvers = apiv1.RiskClass_RISK_CLASS_MEDIUM, 1
	if verb, _ := button("a proposal", e.reviewOf("a proposal", "POST", "/advanced/features/hold", hold)); verb != "Propose" {
		t.Errorf("a change with a second approver: %q, want Propose", verb)
	}
}

// TestAdvancedReviewTexts (GUI review 0.54 group A: R4 H1, R4 M3, R4 M4, R4 M13): the titles and notes of the reviews
// of Advanced say the action, have no fixed risk word (the server sends the risk), and the Remove buttons are red.
func TestAdvancedReviewTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	for _, c := range []struct {
		what, path string
		form       url.Values
		want, not  []string
	}{
		{"cancel of the recipients", "/advanced/backup/target/recipients/cancel", nil,
			[]string{"<h1>Cancel the new recipients of the backups</h1>", "recipients of before"}, []string{"(medium)"}},
		{"cancel of a lowering", "/advanced/approvals/cancel", nil, nil, []string{"Medium:"}},
		{"approval requirements", "/advanced/approvals", url.Values{"class": {"high"}, "approvers": {"1"},
			"step_up": {"login"}, "approver_step_up": {"login"}, "role": {"admin"}, "waiting": {"72h"}},
			[]string{"<h1>The approval requirements of the class high</h1>"}, []string{"weaker table waits: below", "Critical."}},
		{"hold", "/advanced/features/hold", url.Values{"name": {"device/x"}},
			[]string{"<h1>Hold the device feature device/x</h1>"}, []string{"hold on"}},
		{"release", "/advanced/features/release", url.Values{"name": {"device/x"}},
			[]string{"<h1>Release the hold of the device feature device/x</h1>"}, []string{"hold off"}},
		{"unmanaged off", "/advanced/unmanaged/gate", url.Values{"max": {"off"}},
			[]string{"<h1>Unmanaged devices: off</h1>", "No new certificate"}, []string{"An exception"}},
		{"unmanaged on", "/advanced/unmanaged/gate", url.Values{"max": {"30d"}},
			[]string{"Unmanaged devices: on, certificates of at most 30d", "An exception"}, []string{"(critical)"}},
		{"remove the webhook", "/advanced/webhook/remove", nil, nil, []string{"(high)"}},
		{"backup policy", "/advanced/backup/policy", url.Values{"enabled": {"on"}, "interval": {"12h"},
			"max_age": {"25h"}, "waiting": {"96h"}}, nil, []string{"High;"}},
	} {
		b := e.reviewOf(c.what, "POST", c.path, c.form)
		for _, w := range c.want {
			if !strings.Contains(b, w) {
				t.Errorf("%s: no %q: %s", c.what, w, b)
			}
		}
		for _, n := range c.not {
			if strings.Contains(b, n) {
				t.Errorf("%s: %q: %s", c.what, n, b)
			}
		}
	}
	e.f.offlineRoot = true
	b := e.reviewOf("keys", "POST", "/advanced/nodes/nod_n2/keys", nil)
	if !strings.Contains(b, "when Server nodes shows that the keys wait") {
		t.Errorf("the keys with an offline root: the order of the steps: %s", b)
	}
	page := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, w := range []string{`/remove" class="inline"><button type="submit" class="danger">Remove …</button>`,
		`<button type="submit" class="danger">Remove the webhook …</button>`} {
		if !strings.Contains(page, w) {
			t.Errorf("Advanced: no %q", w)
		}
	}
}

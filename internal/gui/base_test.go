package gui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestPagesBelowBase (F40 of the security review of 0.11.0): a browser sends the cookie of localhost to each port.
// Thus the pages are below a random path, and the cookie has this path: another local web server gets the cookie
// only when it knows the path.
func TestPagesBelowBase(t *testing.T) {
	e := newEnv(t)
	e.raw = true
	base := e.s.prefix
	if len(base) < 20 || !strings.HasPrefix(base, "/s/") || !strings.HasSuffix(base, "/") {
		t.Fatalf("base %q", base)
	}
	u, _ := url.Parse(e.s.URL())
	if u.Path != base {
		t.Fatalf("URL %s", e.s.URL())
	}
	w := e.req("POST", base+"auth", url.Values{"secret": {u.Fragment}}, nil)
	var path string
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			path = c.Path
			e.cookie = c
		}
	}
	if path != base {
		t.Fatalf("cookie path %q, want %q", path, base)
	}
	if w := e.req("GET", "/device", nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("a page outside the base: %d", w.Code)
	}
	b := e.req("GET", base+"device", nil, nil).Body.String()
	if !strings.Contains(b, `href="`+base+`static/gui.css"`) || !strings.Contains(b, `data-base="`+base+`"`) ||
		strings.Contains(b, `href="/device"`) {
		t.Errorf("links without the base: %s", b)
	}
	if w := e.req("GET", base+"account", nil, nil); w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), base+"login?next=/account") {
		t.Errorf("redirect %d %s", w.Code, w.Header().Get("Location"))
	}
}

// TestSecondUseStops (F41): a second use of the secret is a theft: each session ends, and the GUI stops.
func TestSecondUseStops(t *testing.T) {
	e := newEnv(t)
	sec := e.secret()
	e.login() // the thief
	ls, err := e.s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(e.s.URL())
	e.host = u.Host
	e.s.mu.Lock()
	e.s.secret, e.s.used = "", sec // Listen made a new secret: the state after the use of sec
	e.s.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- e.s.Serve(context.Background(), ls) }()
	for i := 0; i < 100; i++ {
		e.s.mu.Lock()
		up := e.s.stopServe != nil
		e.s.mu.Unlock()
		if up {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	thief := e.cookie
	e.cookie = nil
	if w := e.req("POST", "/auth", url.Values{"secret": {sec}}, nil); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), "used before") {
		t.Fatalf("second use: %d %s", w.Code, w.Body)
	}
	e.cookie = thief
	if w := e.req("GET", "/device", nil, nil); w.Code == http.StatusOK && !strings.Contains(w.Body.String(), `id="start"`) {
		t.Error("the session of the thief is still valid")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the GUI did not stop")
	}
}

// TestApproveProposalStepUpFor (F31): the approval of a proposal with an origin (MCP) asks for the step-up also
// with a valid step-up, and the step-up is for this change set.
func TestApproveProposalStepUpFor(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.stepUp = e.now.Add(10 * time.Minute) // a valid step-up: not enough for an MCP proposal
	cs, _ := e.f.ChangeSets(context.Background(), 0)
	h := sha256.Sum256(cs[0].GetChangeSet().GetBody())
	w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil)
	loc := w.Header().Get("Location")
	rev := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(rev, `name="password"`) || !strings.Contains(rev, "the proposal of a program (MCP)") ||
		!strings.Contains(rev, `data-review="`) {
		t.Fatalf("review: %s", rev)
	}
	e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if !e.f.called(fmt.Sprintf("stepup-for %x", h)) || !e.f.called("decide chg_1 true") {
		t.Fatalf("calls %v", e.f.calls)
	}
}

// TestPasskeyApproval (F21, question 150): under the policy webauthn-high, the approval of a high proposal needs a
// passkey assertion over the approval: the review shows only the passkey button; the ceremony of the kind approve
// gets the challenge of the approval; the apply submits the approval with the assertion.
func TestPasskeyApproval(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.stepUpPolicy = "webauthn-high" // the fake proposal chg_1 is high
	w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil)
	loc := w.Header().Get("Location")
	rid := strings.TrimPrefix(loc, "/review/")
	rev := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(rev, `data-passkey="approve"`) || strings.Contains(rev, `name="password"`) {
		t.Fatalf("review: %s", rev)
	}
	// Without the assertion, the apply is refused.
	if w := e.req("POST", loc, url.Values{"action": {"apply"}}, nil); e.f.called("decide chg_1 true") {
		t.Fatalf("applied without a passkey: %d", w.Code)
	}
	begin := e.postJSON("/webauthn/begin", map[string]any{"kind": "approve", "review": rid})
	var b struct {
		ID      string `json:"id"`
		Options struct {
			Challenge, RpID string
		} `json:"options"`
	}
	if err := json.Unmarshal(begin.Body.Bytes(), &b); err != nil || b.Options.RpID != "localhost" ||
		b.Options.Challenge != base64.RawURLEncoding.EncodeToString([]byte("challenge of chg_1")) {
		t.Fatalf("begin: %s", begin.Body)
	}
	resp := map[string]any{"rawId": base64.RawURLEncoding.EncodeToString([]byte{0xab, 0xcd}), "response": map[string]any{
		"authenticatorData": "AAAA", "clientDataJSON": "e30", "signature": "AQ"}}
	if fin := e.postJSON("/webauthn/finish", map[string]any{"id": b.ID, "response": resp, "next": loc}); fin.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", fin.Code, fin.Body)
	}
	e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	if !e.f.called("prepare chg_1 true") || !e.f.called("assertion abcd") || !e.f.called("decide chg_1 true") {
		t.Fatalf("calls %v", e.f.calls)
	}
}

// TestStepUpEachChange (question 141): under auth.step_up.each_change, the review of an own change set asks for the
// password and the TOTP code (also for a low change), and the apply makes the step-up for this change set.
func TestStepUpEachChange(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.eachChange = true
	w := e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"laptop2"}}, nil)
	loc := w.Header().Get("Location")
	if rev := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(rev, `name="password"`) {
		t.Fatalf("review without the step-up: %s", rev)
	}
	e.req("POST", loc, url.Values{"action": {"apply"}, "password": {"pw"}, "code": {"123456"}}, nil)
	if !e.f.called("begin") || !e.f.called(fmt.Sprintf("stepup-for %x", "hash of the change set")) || !e.f.called("submit") {
		t.Fatalf("calls %v", e.f.calls)
	}
}

// TestApproverLoginUnderAuthorPasskey (S-171, SR-2026-12-06): under the table high = a passkey of the author and a
// login step-up of the approvers, an approver without a passkey approves with the step-up of the login. The old field
// step_up_critical (webauthn-high: from the step-up of the author) does not decide it.
func TestApproverLoginUnderAuthorPasskey(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.stepUpPolicy = "webauthn-high"
	e.f.requirement = &raftv1.ApprovalRequirement{StepUp: "passkey", Approvers: 1, ApproverRole: "admin-or-owner",
		ApproverStepUp: "login"}
	loc := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil).Header().Get("Location")
	rev := e.req("GET", loc, nil, nil).Body.String()
	if strings.Contains(rev, `data-passkey="approve"`) {
		t.Fatalf("the approver needs a passkey: %s", rev)
	}
}

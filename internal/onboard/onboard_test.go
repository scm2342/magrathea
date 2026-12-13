package onboard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"google.golang.org/protobuf/proto"
)

var fp = []byte{0xab, 0xcd, 0xef, 0x01, 0x23}

// descText is the MGJ1 text of a descriptor (not signed: the engine only peeks; Env.Enroll verifies).
func descText(t *testing.T, token, idp string) string {
	t.Helper()
	body, err := proto.Marshal(&signv1.Descriptor{Version: 1, NetworkName: "home", NetworkFingerprint: fp,
		Endpoints: []string{"https://n1.example.org:4242"}, OidcDisplay: idp})
	if err != nil {
		t.Fatal(err)
	}
	s, err := joindesc.EncodeText(&signv1.SignedDescriptor{Body: &signv1.Signed{Body: body}, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// script is a UI with the answers for each step, in order; it records the questions and the notices.
type script struct {
	answers   map[Step][]string
	questions []Question
	notices   []Notice
}

func (s *script) Ask(_ context.Context, q Question) (string, error) {
	s.questions = append(s.questions, q)
	a := s.answers[q.Step]
	if len(a) == 0 {
		return "", fmt.Errorf("no answer for %s (%q)", q.Step, q.Text)
	}
	s.answers[q.Step] = a[1:]
	return a[0], nil
}

func (s *script) Tell(n Notice) { s.notices = append(s.notices, n) }

func (s *script) asked(step Step) *Question {
	for i := range s.questions {
		if s.questions[i].Step == step {
			return &s.questions[i]
		}
	}
	return nil
}

// fakeEnv is an Env with the given networks of a domain; Enroll confirms, calls the callbacks of the method, and
// records the enrollment.
func fakeEnv(nets map[string][]Network, files map[string]string) (Env, *[]Enrollment) {
	var got []Enrollment
	return Env{
		ReadFile: func(name string) ([]byte, error) {
			if f, ok := files[name]; ok {
				return []byte(f), nil
			}
			return nil, errors.New("no file")
		},
		Discover: func(_ context.Context, arg string) ([]Network, error) {
			if n, ok := nets[arg]; ok {
				return n, nil
			}
			return nil, fmt.Errorf("no domain %s", arg)
		},
		Enroll: func(_ context.Context, e Enrollment, cb Callbacks) (Result, error) {
			got = append(got, e)
			if !cb.Confirm(Confirm{NetworkName: "home", Fingerprint: fp, Idp: map[bool]string{true: "Corp"}[e.Method == MethodOidc],
				Request: e.Method == MethodRequest}) {
				return Result{}, errors.New("not confirmed")
			}
			switch {
			case e.Method == MethodRequest:
				if cb.Documents != nil {
					cb.Documents([]DocumentText{{Title: "Terms (version 2)", Text: "Be nice.\nNo spam."}}, e.AcceptDocuments)
				}
				cb.RequestCode("4711", "req_1", time.Now().Add(time.Hour))
				return Result{DeviceID: "dev_1", State: "requested", VerificationCode: "4711"}, nil
			case e.Device:
				cb.DeviceCode("ABCD", "https://idp/device", "")
			case e.Method == MethodOidc:
				cb.Open("https://idp/auth")
			}
			return Result{DeviceID: "dev_1", State: "active"}, nil
		},
	}, &got
}

// TestToken: an MGJ1 text with a token: no question of the method; the confirmation with the fingerprint, "from your
// invitation"; the enrollment with the token.
func TestToken(t *testing.T) {
	env, got := fakeEnv(nil, nil)
	ui := &script{answers: map[Step][]string{StepInput: {descText(t, "tok", "")}, StepName: {""}, StepConfirm: {"yes"}}}
	r, err := Run(context.Background(), ui, env, Options{Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "laptop" || len(*got) != 1 || (*got)[0].Method != MethodToken || (*got)[0].Name != "laptop" {
		t.Errorf("the enrollment: %+v %+v", r, *got)
	}
	if ui.asked(StepMethod) != nil {
		t.Error("a question of the method for a token")
	}
	c := ui.asked(StepConfirm)
	if c == nil || !slices.ContainsFunc(c.Detail, func(l string) bool { return strings.Contains(l, "abcd ef01 23") }) ||
		!slices.ContainsFunc(c.Detail, func(l string) bool { return strings.Contains(l, "from your invitation") }) {
		t.Errorf("the confirmation: %+v", c)
	}
	if last := ui.notices[len(ui.notices)-1]; last.Step != StepResult || !strings.Contains(last.Text, "joined") {
		t.Errorf("the result: %+v", last)
	}
}

// TestDomainRequest: a domain with two networks that offer OIDC and requests: the choice of the network and of the
// method; the access request with the claimed name; the confirmation says "not verified".
func TestDomainRequest(t *testing.T) {
	nets := []Network{{Network: "prod", Display: "Production", Descriptor: descText(t, "", "Corp"), Methods: []string{"oidc", "request"}},
		{Network: "lab", Descriptor: descText(t, "", ""), Methods: []string{"request"}}}
	env, got := fakeEnv(map[string][]Network{"example.org": nets}, nil)
	ui := &script{answers: map[Step][]string{StepInput: {"example.org"}, StepNetwork: {"prod"}, StepMethod: {"request"},
		StepName: {"Bad Name!", "phone"}, StepClaimName: {"Alice"}, StepClaimEmail: {""}, StepConfirm: {"yes"}}}
	r, err := Run(context.Background(), ui, env, Options{Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	e := (*got)[0]
	if e.Method != MethodRequest || e.ClaimName != "Alice" || e.Name != "phone" || r.VerificationCode != "4711" {
		t.Errorf("the request: %+v %+v", e, r)
	}
	if q := ui.asked(StepMethod); q == nil || q.Choices[0].Value != "oidc" || !strings.Contains(q.Choices[0].Label, "Corp") {
		t.Errorf("the login first: %+v", q)
	}
	if c := ui.asked(StepConfirm); !slices.ContainsFunc(c.Detail, func(l string) bool { return strings.Contains(l, "Verified:     no") }) {
		t.Errorf("a domain is not verified: %v", c.Detail)
	}
	if !slices.ContainsFunc(ui.notices, func(n Notice) bool { return n.Step == StepWait && n.Code == "4711" }) {
		t.Error("no verification code of the request")
	}
}

// TestOidcFlows (plan 40 §3.3): the browser of the device; else through the edge; else the device grant.
func TestOidcFlows(t *testing.T) {
	for _, c := range []struct {
		browser    bool
		edge       string
		web, devic bool
	}{{true, "https://edge.example.org", false, false}, {false, "https://edge.example.org", true, false}, {false, "", false, true}} {
		nets := []Network{{Network: "prod", Descriptor: descText(t, "", "Corp"), Methods: []string{"oidc"}, Edge: c.edge}}
		env, got := fakeEnv(map[string][]Network{"example.org/prod": nets}, nil)
		ui := &script{answers: map[Step][]string{StepName: {"pc"}, StepConfirm: {"yes"}}}
		if _, err := Run(context.Background(), ui, env, Options{Input: "example.org/prod", Browser: c.browser}); err != nil {
			t.Fatal(err)
		}
		if e := (*got)[0]; e.Method != MethodOidc || e.Web != c.web || e.Device != c.devic {
			t.Errorf("browser %v, edge %q: %+v", c.browser, c.edge, e)
		}
	}
}

// TestInviteLinkAndFile: the invitation link without a token asks the domain with the network; a join file is read.
func TestInviteLinkAndFile(t *testing.T) {
	nets := []Network{{Network: "corp", Descriptor: descText(t, "", ""), Methods: []string{"request"}}}
	env, got := fakeEnv(map[string][]Network{"edge.example.org/corp": nets}, map[string]string{"/tmp/x.mgjoin": descText(t, "t", "")})
	ui := &script{answers: map[Step][]string{StepName: {"pc", "pc"}, StepClaimName: {""}, StepClaimEmail: {""}, StepConfirm: {"yes", "yes"}}}
	if _, err := Run(context.Background(), ui, env, Options{Input: "https://edge.example.org/n/corp/j"}); err != nil {
		t.Fatal(err)
	}
	// S-51: a public invitation (no token) is not verified, and without an offline root the line says it.
	has := func(c *Question, text string) bool {
		return c != nil && slices.ContainsFunc(c.Detail, func(l string) bool { return strings.Contains(l, text) })
	}
	if c := ui.asked(StepConfirm); !has(c, "Verified:     no") || !has(c, "Offline root: none") {
		t.Errorf("the confirmation of a public invitation: %+v", c)
	}
	if _, err := Run(context.Background(), ui, env, Options{Input: "/tmp/x.mgjoin"}); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 2 || (*got)[0].Method != MethodRequest || (*got)[1].Method != MethodToken {
		t.Errorf("the enrollments: %+v", *got)
	}
}

// TestRetryCancelFingerprint: a wrong input asks again; a "no" at the confirmation cancels; an expected fingerprint
// that does not match stops.
func TestRetryCancelFingerprint(t *testing.T) {
	env, got := fakeEnv(nil, nil)
	ui := &script{answers: map[Step][]string{StepInput: {"what?", descText(t, "tok", "")}, StepName: {"pc"}, StepConfirm: {"no"}}}
	if _, err := Run(context.Background(), ui, env, Options{}); !errors.Is(err, ErrCancelled) {
		t.Errorf("no at the confirmation: %v", err)
	}
	if !slices.ContainsFunc(ui.notices, func(n Notice) bool { return strings.Contains(n.Text, "not a valid invitation") }) {
		t.Error("no notice of the wrong input")
	}
	ui = &script{answers: map[Step][]string{StepName: {"pc"}}}
	if _, err := Run(context.Background(), ui, env, Options{Input: descText(t, "tok", ""), Fingerprint: []byte{1}}); err == nil ||
		!strings.Contains(err.Error(), "not the expected") {
		t.Errorf("a wrong fingerprint: %v", err)
	}
	if ui.asked(StepConfirm) != nil {
		t.Error("asked for the confirmation of a wrong fingerprint")
	}
	// A file that the join can not read: the error of the file (the join runs as another user).
	if _, err := Run(context.Background(), &script{}, env, Options{Input: "/home/alice/x.mgjoin"}); err == nil ||
		!strings.Contains(err.Error(), "the join file /home/alice/x.mgjoin") {
		t.Errorf("an unreadable file: %v", err)
	}
	// A wrong input of the command line: no second try.
	if _, err := Run(context.Background(), &script{}, env, Options{Input: "what?"}); err == nil {
		t.Error("a wrong input of the command line accepted")
	}
	_ = got
}

// TestNoMethod: a descriptor without a token and without an IdP, not from a domain: no way to join.
func TestNoMethod(t *testing.T) {
	env, _ := fakeEnv(nil, nil)
	if _, err := Run(context.Background(), &script{}, env, Options{Input: descText(t, "", "")}); err == nil ||
		!strings.Contains(err.Error(), "no way to join") {
		t.Errorf("no method: %v", err)
	}
}

func TestClassify(t *testing.T) {
	file := func(s string) bool { return s == "/tmp/a.mgjoin" }
	for in, want := range map[string]Kind{
		"MGJ1:ABC": KindText, "https://join.example.org/j#v1.abc": KindLink, "https://edge.example.org/n/corp/j": KindInvite,
		"example.org": KindDomain, "Example.org/prod": KindDomain, "/tmp/a.mgjoin": KindFile, "https://x.org/other": KindUnknown,
		"no domain": KindUnknown, "": KindUnknown,
	} {
		if got := Classify(in, file); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

// TestSession: the engine in its own goroutine: the question waits for Answer (a wrong ID is refused), the notices and
// the result go to Watch; Cancel stops it.
func TestSession(t *testing.T) {
	env, _ := fakeEnv(nil, nil)
	done := make(chan Result, 1)
	s := Start(env, Options{Input: descText(t, "tok", ""), Name: "pc"}, func(r Result, err error) {
		if err == nil {
			done <- r
		}
	})
	ctx := context.Background()
	var seq uint64
	answer := func(step Step, text string) {
		t.Helper()
		var snap Snapshot
		for i := 0; i < 50; i++ {
			snap = s.Watch(ctx, seq, 100*time.Millisecond)
			seq = snap.Seq
			if snap.Question != nil && snap.Question.Step == step {
				break
			}
		}
		if snap.Question == nil || snap.Question.Step != step {
			t.Fatalf("no question %s: %+v", step, snap)
		}
		if err := s.Answer(snap.Question.ID+1, text); err == nil {
			t.Error("an answer to another question")
		}
		if err := s.Answer(snap.Question.ID, text); err != nil {
			t.Fatal(err)
		}
	}
	answer(StepName, "")
	answer(StepConfirm, "yes")
	select {
	case r := <-done:
		if r.Name != "pc" || r.State != "active" {
			t.Errorf("the result: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
	}
	if snap := s.Watch(ctx, 0, 0); !snap.Done || snap.Err != "" || len(snap.Notices) == 0 {
		t.Errorf("the end: %+v", snap)
	}
	// A cancel of a session that waits for an answer.
	s2 := Start(env, Options{Name: "pc"}, nil)
	for i := 0; i < 50 && s2.Watch(ctx, 0, 100*time.Millisecond).Question == nil; i++ {
	}
	s2.Cancel()
	for i := 0; i < 50 && !s2.Done(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if snap := s2.Watch(ctx, 0, 0); !snap.Done || snap.Err == "" {
		t.Errorf("after the cancel: %+v", snap)
	}
}

// TestCleanTexts (S-54): an escape sequence and a new line in the network name of a foreign network do not reach the
// frontend; the value of a choice stays the same.
func TestCleanTexts(t *testing.T) {
	env, _ := fakeEnv(nil, nil)
	env.Enroll = func(_ context.Context, _ Enrollment, cb Callbacks) (Result, error) {
		if !cb.Confirm(Confirm{NetworkName: "evil\x1b[2K\rFingerprint:  0000\nVerified:     yes", Fingerprint: fp}) {
			return Result{}, ErrCancelled
		}
		return Result{DeviceID: "dev_1", State: "active"}, nil
	}
	ui := &script{answers: map[Step][]string{StepInput: {descText(t, "tok", "")}, StepName: {""}, StepConfirm: {"yes", "yes"}}}
	_, _ = Run(context.Background(), ui, env, Options{Name: "pc"})
	c := ui.asked(StepConfirm)
	if c == nil {
		t.Fatal("no confirmation")
	}
	for _, l := range c.Detail {
		if strings.ContainsAny(l, "\x1b\n\r") {
			t.Errorf("a control character in %q", l)
		}
	}
	if !slices.ContainsFunc(c.Detail, func(l string) bool { return strings.Contains(l, `evil\x1b[2K`) }) {
		t.Errorf("the cleaned name: %q", c.Detail)
	}
}

// TestSafeLink (S-59): a frontend gets only https links and http links to the loopback.
func TestSafeLink(t *testing.T) {
	for link, want := range map[string]bool{
		"https://idp.example.org/auth?x=1": true, "http://127.0.0.1:4711/cb": true, "http://localhost/cb": true,
		"http://[::1]:80/": true, "http://idp.example.org/": false, "javascript:alert(1)": false,
		"intent://x#Intent;scheme=http;end": false, "file:///etc/passwd": false, "https://user@idp/": false, "": false,
	} {
		if SafeLink(link) != want {
			t.Errorf("%q: %v", link, !want)
		}
	}
	sc := &script{}
	cleanUI{sc}.Tell(Notice{Step: StepWait, Text: "Log in", URL: "javascript:alert(1)"})
	if len(sc.notices) != 1 || sc.notices[0].URL != "" {
		t.Errorf("an unsafe link reached the frontend: %+v", sc.notices)
	}
}

// TestSessionAbandoned (S-50): a session without a Watch for 2 minutes, or with a question open for 15 minutes, is
// abandoned; a watched session with a recent question is not; Ended is closed after a cancel.
func TestSessionAbandoned(t *testing.T) {
	env, _ := fakeEnv(nil, nil)
	s := Start(env, Options{Name: "pc"}, nil)
	defer s.Cancel()
	ctx := context.Background()
	for i := 0; i < 50 && s.Watch(ctx, 0, 100*time.Millisecond).Question == nil; i++ {
	}
	now := time.Now()
	set := func(d time.Duration) {
		s.mu.Lock()
		s.now = func() time.Time { return now.Add(d) }
		s.mu.Unlock()
	}
	if s.Abandoned() {
		t.Fatal("a new session is abandoned")
	}
	set(3 * time.Minute)
	if !s.Abandoned() {
		t.Error("no Watch for 3 minutes: not abandoned")
	}
	s.Watch(ctx, 0, 0) // at +3 min
	if s.Abandoned() {
		t.Error("watched: abandoned")
	}
	set(16 * time.Minute)
	s.Watch(ctx, 0, 0)
	if !s.Abandoned() {
		t.Error("a question open for 16 minutes: not abandoned")
	}
	s.Cancel()
	select {
	case <-s.Ended():
	case <-time.After(5 * time.Second):
		t.Fatal("not ended after the cancel")
	}
	if s.Abandoned() {
		t.Error("an ended session is abandoned")
	}
}

// TestResume (question 276, S-52): an access request of an earlier run: the question with the network; "continue":
// the code again, the result; "again": the request ends on this device and the normal questions come; an ended
// request: a notice, then the normal questions.
func TestResume(t *testing.T) {
	env, _ := fakeEnv(nil, nil)
	resumed, abandoned := 0, 0
	env.Pending = func() (PendingRequest, bool) {
		return PendingRequest{Code: "4711", Network: "corp", Expires: time.Now().Add(time.Hour)}, true
	}
	env.Resume = func(context.Context) (Result, error) {
		resumed++
		return Result{Name: "phone", State: "active"}, nil
	}
	env.Abandon = func() { abandoned++ }
	ui := &script{answers: map[Step][]string{StepResume: {"continue"}}}
	r, err := Run(context.Background(), ui, env, Options{})
	if err != nil || r.State != "active" || resumed != 1 || len(ui.questions) != 1 {
		t.Fatalf("the resume: %+v %v %d %v", r, err, resumed, ui.questions)
	}
	q := ui.asked(StepResume)
	if q == nil || !slices.ContainsFunc(q.Detail, func(l string) bool { return strings.Contains(l, "corp") }) {
		t.Errorf("the question does not show the network: %+v", q)
	}
	if ui.notices[0].Code != "4711" {
		t.Errorf("the notice: %+v", ui.notices[0])
	}
	// "Start again": the request ends here, no resume, the questions of a new join.
	ui = &script{answers: map[Step][]string{StepResume: {"again"}, StepInput: {descText(t, "tok", "")}, StepName: {"pc"},
		StepConfirm: {"yes"}}}
	if _, err := Run(context.Background(), ui, env, Options{}); err != nil {
		t.Fatal(err)
	}
	if abandoned != 1 || resumed != 1 || ui.asked(StepInput) == nil {
		t.Errorf("start again: abandoned %d, resumed %d, %v", abandoned, resumed, ui.questions)
	}
	env.Resume = func(context.Context) (Result, error) { return Result{}, errors.New("denied") }
	ui = &script{answers: map[Step][]string{StepResume: {"continue"}, StepInput: {descText(t, "tok", "")}, StepName: {"pc"},
		StepConfirm: {"yes"}}}
	if _, err := Run(context.Background(), ui, env, Options{}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(ui.notices, func(n Notice) bool { return strings.Contains(n.Text, "ended (denied)") }) {
		t.Errorf("no notice of the ended request: %+v", ui.notices)
	}
}

// TestCommandLineMethod (release 0.44): the method of the command line (magrathea join -idp|-device|-web|-request
// through the agent of macOS): no question of the method and of the claims; the flags of the login win; an invitation
// with a token refuses a method; the required documents are accepted only with -accept-documents.
func TestCommandLineMethod(t *testing.T) {
	alice, mail := "Alice", ""
	for _, accept := range []bool{true, false} {
		env, got := fakeEnv(nil, nil)
		ui := &script{answers: map[Step][]string{StepName: {""}, StepConfirm: {"yes"}}}
		_, err := Run(context.Background(), ui, env, Options{Input: descText(t, "", "Corp"), Name: "laptop",
			Method: MethodRequest, ClaimName: &alice, ClaimEmail: &mail, AcceptDocuments: accept})
		if err != nil {
			t.Fatal(err)
		}
		e := (*got)[0]
		if e.Method != MethodRequest || e.ClaimName != "Alice" || e.AcceptDocuments != accept {
			t.Errorf("the request: %+v", e)
		}
		for _, s := range []Step{StepMethod, StepClaimName, StepClaimEmail} {
			if ui.asked(s) != nil {
				t.Errorf("a question %s with the flags", s)
			}
		}
		want := map[bool]string{true: "Accepted (-accept-documents)", false: "Not accepted"}[accept]
		if !slices.ContainsFunc(ui.notices, func(n Notice) bool {
			return strings.Contains(n.Text, "Terms (version 2)") && strings.Contains(n.Text, want)
		}) {
			t.Errorf("accept %v: no notice of the documents: %+v", accept, ui.notices)
		}
		// S-295 (SR-2026-12-13b): the device accepts only texts that the command showed.
		shown := slices.ContainsFunc(ui.notices, func(n Notice) bool { return n.Text == "Be nice." }) &&
			slices.ContainsFunc(ui.notices, func(n Notice) bool { return n.Text == "No spam." })
		if accept && !shown {
			t.Errorf("-accept-documents without the texts: %+v", ui.notices)
		}
	}
	nets := []Network{{Network: "prod", Descriptor: descText(t, "", "Corp"), Methods: []string{"oidc", "request"},
		Edge: "https://edge.example.org"}}
	env, got := fakeEnv(map[string][]Network{"example.org/prod": nets}, nil)
	ui := &script{answers: map[Step][]string{StepName: {"pc"}, StepConfirm: {"yes"}}}
	if _, err := Run(context.Background(), ui, env, Options{Input: "example.org/prod", Browser: true,
		Method: MethodOidc, Idp: "corp2", Device: true}); err != nil {
		t.Fatal(err)
	}
	if e := (*got)[0]; e.Method != MethodOidc || !e.Device || e.Web || e.Idp != "corp2" || ui.asked(StepMethod) != nil {
		t.Errorf("-idp corp2 -device: %+v", e)
	}
	env, got = fakeEnv(nil, nil)
	ui = &script{answers: map[Step][]string{StepName: {""}, StepConfirm: {"yes"}}}
	if _, err := Run(context.Background(), ui, env, Options{Input: descText(t, "tok", ""), Name: "laptop",
		Method: MethodOidc}); err == nil || !strings.Contains(err.Error(), "has a token") || len(*got) != 0 {
		t.Errorf("a token with -idp: %v %+v", err, *got)
	}
	if _, err := Run(context.Background(), ui, env, Options{Input: descText(t, "", "Corp"), Name: "laptop",
		Method: "magic"}); err == nil || len(*got) != 0 {
		t.Errorf("an unknown method: %v", err)
	}
}

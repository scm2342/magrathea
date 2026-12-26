package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"image/color"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The tests of plan 67 §7 step h for the TUI (B9, B15, B23, B25; the targets R2, R6 and R8).

// stagedHash is the hash of the change set that fakePending.Stage signs.
var stagedHash = sha256.Sum256([]byte("the signed change set"))

// Stage signs the change set before the step-up for its hash (question 141), as admin.Prepared.Begin.
func (p fakePending) Stage(context.Context) (Staged, error) {
	p.f.staged++
	return fakeStaged(p), nil
}

type fakeStaged struct{ f *fake }

func (s fakeStaged) ChangeSetHash() []byte { return stagedHash[:] }

// Submit refuses the change set without the step-up for its hash when the network has the step-up for each change.
func (s fakeStaged) Submit(ctx context.Context, _ *raftv1.PasskeyAssertion) (uint64, error) {
	if s.f.who.GetStepUpEachChange() && !bytes.Equal(s.f.stepUpFor, stagedHash[:]) {
		return 0, errors.New("the change set needs a step-up for it")
	}
	return fakePending(s).Submit(ctx)
}

// TestStepUpEachChange (B15, TUI-08, question 582): with the step-up for each change, y signs the change set, asks
// for the step-up for its hash, and then submits it, as the CLI does. Esc in the step-up sends nothing.
func TestStepUpEachChange(t *testing.T) {
	f := adminFake(t)
	f.who.StepUpEachChange = true
	m := loggedIn(t, f)
	keys(t, m, "2", "a")
	wantScreen(t, m, "Approve device new-phone", "asks for the step-up for this change")
	keys(t, m, "y")
	wantScreen(t, m, "Step-up for bob", "this change needs a step-up for it", "Password:")
	dontWantScreen(t, m, "make this change in magrathea gui or the CLI")
	keys(t, m, "esc")
	if f.submits != 0 {
		t.Fatalf("%d submits after esc in the step-up", f.submits)
	}
	keys(t, m, "y", f.password, "enter", f.code, "enter")
	wantScreen(t, m, "Approve device new-phone: applied, revision 8.")
	if f.submits != 1 || f.stepUps != 1 || !bytes.Equal(f.stepUpFor, stagedHash[:]) {
		t.Fatalf("%d submits, %d step-ups, step-up for %x", f.submits, f.stepUps, f.stepUpFor)
	}
}

// TestStepUpEachChangeAddDevice (B15): "add device" can not make the step-up for its token; y names the command
// palette before it signs anything.
func TestStepUpEachChangeAddDevice(t *testing.T) {
	f := adminFake(t)
	f.who.StepUpEachChange = true
	m := loggedIn(t, f)
	keys(t, m, "a", "y")
	wantScreen(t, m, "this change needs a step-up for it", ": admin token create")
	if f.submits != 0 {
		t.Fatalf("%d submits", f.submits)
	}
}

// TestBusyNoTypeAhead (B9, TUI-12, R2): while the server node makes the review, the status line shows the progress
// at once, and the keys typed in this time do not reach the review (y would apply the change).
func TestBusyNoTypeAhead(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2", "j")
	f.prepBlock = make(chan struct{})
	_, cmd := m.Update(keyMsg("R"))
	wantScreen(t, m, "… Asking a server node for the review · esc: stop")
	for _, k := range []string{"y", "j", "n", "y"} {
		if _, c := m.Update(keyMsg(k)); c != nil {
			t.Fatalf("the key %s started a command while the review loads", k)
		}
	}
	close(f.prepBlock)
	for _, msg := range runCmd(cmd) {
		run(t, m, msg)
	}
	wantScreen(t, m, "Revoke device laptop", "Apply this change?")
	if f.submits != 0 {
		t.Fatalf("%d submits: a key typed during the wait applied the change", f.submits)
	}
}

// TestBusyStop (B9): esc stops the wait for a review; the late result is dropped, and nothing changes.
func TestBusyStop(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2", "j")
	f.prepBlock = make(chan struct{})
	_, cmd := m.Update(keyMsg("R"))
	run(t, m, keyMsg("esc"))
	wantScreen(t, m, "Stopped: Asking a server node for the review.")
	for _, msg := range runCmd(cmd) { // the context of the stopped action ends the wait
		run(t, m, msg)
	}
	dontWantScreen(t, m, "Revoke device laptop", "error")
	keys(t, m, "j") // the keys work again
	if m.busy != nil || m.rev != nil {
		t.Fatalf("busy %v, review %v", m.busy, m.rev)
	}
}

// TestExitChoice (B23, TUI-18): e opens the list of the choices; only enter applies the selected one, so the traffic
// does not pass each exit node on the way. esc changes nothing.
func TestExitChoice(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, exit: &localv1.LocalExit{Mode: "default-on",
		ExitNodes: []string{"eu-1", "us-1", "ap-1"}, Active: "eu-1"}}
	m := start(t, f)
	wantScreen(t, m, "e select the exit node")
	keys(t, m, "e")
	wantScreen(t, m, "Select the exit node of this device", "default", "eu-1", "us-1", "ap-1", "off",
		"enter: select · esc: cancel")
	keys(t, m, "j", "j")
	if sel := f.exit.GetSelection(); sel != "" {
		t.Fatalf("a move applied the exit node %q", sel)
	}
	keys(t, m, "esc")
	wantScreen(t, m, "Exit node: nothing changed.")
	keys(t, m, "e", "j", "j", "enter")
	if sel := f.exit.GetSelection(); sel != "us-1" {
		t.Fatalf("selection %q, want us-1", sel)
	}
	wantScreen(t, m, "Exit node selection: us-1")
	// required: no off in the list.
	f.exit = &localv1.LocalExit{Mode: "required", ExitNodes: []string{"eu-1"}, Active: "eu-1", KillSwitch: true}
	keys(t, m, "r", "e")
	dontWantScreen(t, m, "  off")
	keys(t, m, "esc")
}

// TestDisconnectAsks (B23, TUI-18): C asks before a disconnect and names the effect; a connect does not ask.
func TestDisconnectAsks(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, permitted: true}
	m := start(t, f)
	keys(t, m, "C")
	wantScreen(t, m, "Disconnect this device?", "also after a reboot", "through the overlay", "y: yes · n: no")
	keys(t, m, "n")
	if slices.Contains(f.calls, "set-connected false") {
		t.Fatalf("n disconnected: %v", f.calls)
	}
	keys(t, m, "C", "y")
	wantScreen(t, m, "Disconnected: Nebula stopped")
	keys(t, m, "C")
	wantScreen(t, m, "Connected: the agent renews")
}

// TestTokenScreenSecret (B23, TUI-21): the token screen says that the text is a secret; q and enter do not close
// it; esc closes it only after a second esc when no join file was written.
func TestTokenScreenSecret(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 60})
	keys(t, m, "a", "y")
	wantScreen(t, m, "secret", "shown only now")
	keys(t, m, "q", "enter")
	wantScreen(t, m, joinText[:60])
	keys(t, m, "esc")
	wantScreen(t, m, joinText[:60], "esc again: close")
	keys(t, m, "esc")
	wantScreen(t, m, "Token created.", "1 This device")
}

// TestCriticalTypedName (B23, question 581): a critical change without a second approver and without a step-up
// question needs the name of the object typed; a step-up question replaces it.
func TestCriticalTypedName(t *testing.T) {
	f := adminFake(t)
	f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	m := loggedIn(t, f)
	keys(t, m, "2", "j", "R")
	wantScreen(t, m, "Revoke device laptop", "Review: risk critical")
	keys(t, m, "y")
	wantScreen(t, m, "Type the name laptop to apply this critical change")
	keys(t, m, "lap", "enter")
	wantScreen(t, m, "The name does not match")
	if f.submits != 0 {
		t.Fatalf("%d submits with a wrong name", f.submits)
	}
	keys(t, m, "top", "enter")
	wantScreen(t, m, "Revoke device laptop: applied")
	// The step-up question replaces the typed name.
	f.session.StepUpUntilMs = 0
	keys(t, m, "R", "y")
	wantScreen(t, m, "Step-up for bob")
	dontWantScreen(t, m, "Type the name")
	// A second approver (four-eyes) replaces it too.
	keys(t, m, "esc", "n")
	f.session.StepUpUntilMs = now.Add(10 * time.Minute).UnixMilli()
	f.critApprovers = 1
	keys(t, m, "R", "y")
	dontWantScreen(t, m, "Type the name")
}

// fitsScreen fails when the view has more lines than h or a line wider than w.
func fitsScreen(t *testing.T, v string, w, h int) {
	t.Helper()
	lines := strings.Split(v, "\n")
	if len(lines) > h {
		t.Fatalf("%d lines on a screen of %d:\n%s", len(lines), h, v)
	}
	for i, l := range lines {
		if lw := lipgloss.Width(l); lw > w {
			t.Fatalf("line %d has %d columns on a screen of %d:\n%s", i, lw, w, v)
		}
	}
}

// TestOnboardSmallTerminal (B25, TUI-19): in a terminal of 40×12 the onboarding wraps its lines and keeps the
// question and the newest notice; the older notices give way.
func TestOnboardSmallTerminal(t *testing.T) {
	m := newOnboardModel(context.Background(), &fakeOnboard{}, OnboardOptions{})
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 12})
	m.Update(onboardStarted{session: "s1"})
	var ns []*localv1.OnboardNotice
	for i := range 8 {
		ns = append(ns, &localv1.OnboardNotice{Seq: uint64(i + 1),
			Text: fmt.Sprintf("Notice %d: the agent did one more step of the join, and this text is long.", i)})
	}
	m.Update(onboardWatched{r: &localv1.WatchOnboardResponse{Seq: 9, Notices: ns, Question: &localv1.OnboardQuestion{
		Id: 1, Step: "confirm", Text: "Join this network now?", Detail: []string{"Fingerprint:  abcd efgh ijkl mnop qrst uvwx"},
		Choices: []*localv1.OnboardChoice{{Value: "yes", Label: "Join"}, {Value: "no", Label: "Cancel"}}}}})
	v := m.view()
	fitsScreen(t, v, 40, 12)
	for _, want := range []string{"Join this network now?", "Join", "Cancel", "Notice 7"} {
		if !strings.Contains(v, want) {
			t.Fatalf("no %q:\n%s", want, v)
		}
	}
}

// TestOnboardEscAsks (B25, TUI-19): after an answer, esc asks before it stops the join; another key continues. The
// cancel call of the agent runs outside the event loop.
func TestOnboardEscAsks(t *testing.T) {
	f := &fakeOnboard{}
	m := newOnboardModel(context.Background(), f, OnboardOptions{})
	m.Update(onboardStarted{session: "s1"})
	m.Update(onboardWatched{r: &localv1.WatchOnboardResponse{Seq: 1, Question: &localv1.OnboardQuestion{Id: 1,
		Step: "method", Text: "How?", Choices: []*localv1.OnboardChoice{{Value: "oidc", Label: "Log in"}}}}})
	obEnter(t, m)
	if _, cmd := m.Update(keyMsg("esc")); m.cancelled || cmd != nil {
		t.Fatal("esc stopped the join without a question")
	}
	if !strings.Contains(m.view(), "esc again: stop the join") {
		t.Fatalf("no question:\n%s", m.view())
	}
	m.Update(keyMsg("j")) // continue
	if strings.Contains(m.view(), "esc again") {
		t.Fatal("the question stays after another key")
	}
	m.Update(keyMsg("esc"))
	_, cmd := m.Update(keyMsg("esc"))
	if !m.cancelled || cmd == nil {
		t.Fatalf("esc esc: cancelled %v", m.cancelled)
	}
	if _, quit := m.Update(cmd()); quit == nil {
		t.Fatal("no quit after the cancel")
	}
}

// TestFormSmallTerminal (B25, TUI-19): the form of a command with many flags scrolls with the focus in a terminal
// of 80×14; the help of the flag and the command line stay on the screen.
func TestFormSmallTerminal(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	var flags []Flag
	for i := range 20 {
		flags = append(flags, Flag{Name: fmt.Sprintf("flag%02d", i), Usage: fmt.Sprintf("the help of flag %02d", i)})
	}
	m.o.Commands = []Command{{Path: "admin big", Area: "admin", Words: []string{"admin", "big"}, Flags: flags}}
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 14})
	keys(t, m, ":", "big", "enter")
	for range 15 {
		keys(t, m, "tab")
	}
	fitsScreen(t, m.view(), 80, 14)
	wantScreen(t, m, "-flag14:", "the help of flag 14", "magrathea admin big")
}

// TestColorsBeforeTheAnswer (B25, TUI-20): until the terminal tells its background, the TUI uses the ANSI base
// colors, not the colors for a dark background (the sand of the badge is almost not visible on white); after the
// answer of a light terminal, the colors for a light background.
func TestColorsBeforeTheAnswer(t *testing.T) {
	setTheme(themeUnknown)
	defer setTheme(themeUnknown)
	m := loggedIn(t, adminFake(t))
	const darkSand, lightSand = "38;2;253;230;138", "38;2;161;98;7"
	if v := m.view(); strings.Contains(v, darkSand) || !strings.Contains(v, "\x1b[1;33m") {
		t.Fatalf("the badge before the answer: %q", v)
	}
	run(t, m, tea.BackgroundColorMsg{Color: color.White})
	if v := m.view(); !strings.Contains(v, lightSand) {
		t.Fatalf("the badge on a light terminal: %q", v)
	}
}

// TestASCIIMode (B25, TUI-20): in the ASCII mode each screen has only ASCII characters, with the same width; the
// environment turns it on (MAGRATHEA_TUI_ASCII, the Linux console).
func TestASCIIMode(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	if !asciiFromEnv(env(map[string]string{"TERM": "linux"})) || asciiFromEnv(env(map[string]string{"TERM": "xterm"})) ||
		!asciiFromEnv(env(map[string]string{"MAGRATHEA_TUI_ASCII": "1"})) ||
		asciiFromEnv(env(map[string]string{"TERM": "linux", "MAGRATHEA_TUI_ASCII": "0"})) {
		t.Fatal("asciiFromEnv")
	}
	asciiMode = true
	defer func() { asciiMode = false }()
	f := adminFake(t)
	f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	m := loggedIn(t, f)
	check := func(what string) {
		t.Helper()
		v := ansi.ReplaceAllString(m.View().Content, "")
		for _, r := range v {
			if r > 127 {
				t.Fatalf("%s: the character %q in the ASCII mode:\n%s", what, r, v)
			}
		}
		if plain := ansi.ReplaceAllString(m.view(), ""); lipgloss.Width(plain) != lipgloss.Width(v) {
			t.Fatalf("%s: the ASCII mode changed the width", what)
		}
	}
	for _, k := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "0"} {
		keys(t, m, k)
		check("view " + k)
	}
	keys(t, m, "2", "j", "R")
	check("the review")
	keys(t, m, "y")
	check("the typed name")
}

// manyDevices adds n active devices with groups and a last contact to f (a large network, plan 67 §4).
func manyDevices(f *fake, n int) {
	for i := range n {
		f.devices = append(f.devices, &apiv1.Device{Id: fmt.Sprintf("dev_%05d", i), Name: fmt.Sprintf("host-%05d", i),
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "bob", Ip4: fmt.Sprintf("10.87.%d.%d", i/250, i%250+2),
			Groups: []string{"eng", "servers"}, LastSeenMs: now.Add(-time.Duration(i) * time.Second).UnixMilli(),
			OperationalNotAfterMs: now.Add(30 * time.Hour).UnixMilli(), SeenVia: []string{"n1"}})
	}
}

// TestRender2000Devices (R8, TUI-22): one frame of the view Devices with 2000 devices (a key and the render of the
// screen) takes less than 16 ms: the median of 15 frames, so that one slow frame of a loaded host does not count. A
// shared or slow host (the runners of GitHub Actions: a median of 36 ms) passes too when the frame with 2000 devices
// takes at most 30 times a frame with 100 devices on the same host: the time grows with the number of devices, not
// faster. The rows are made once for each frame (exact, on each host).
func TestRender2000Devices(t *testing.T) {
	small := frameMedian(t, 100, false)
	med := frameMedian(t, 2000, true)
	t.Logf("a frame: median %v with 2000 devices, %v with 100 devices", med, small)
	if med > 16*time.Millisecond && med > 30*small {
		t.Fatalf("a frame with 2000 devices takes %v (the limit: 16 ms, or 30 times the %v of 100 devices)", med, small)
	}
}

// frameMedian returns the median time of 15 frames of the view Devices with n devices; rows checks that one frame
// makes the rows one time.
func frameMedian(t *testing.T, n int, rows bool) time.Duration {
	t.Helper()
	f := adminFake(t)
	manyDevices(f, n)
	m := loggedIn(t, f)
	m.o.Now = func() time.Time { return now.Add(time.Duration(time.Now().UnixNano() % 1000)) } // a clock that runs
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})
	keys(t, m, "2")
	wantScreen(t, m, "host-00000")
	var times []time.Duration
	for i := range 15 {
		key := "j"
		if i%5 == 4 {
			key = "G"
		}
		start := time.Now()
		m.Update(keyMsg(key))
		_ = m.View()
		times = append(times, time.Since(start))
	}
	if rows {
		built := m.rowsBuilt
		m.Update(keyMsg("k"))
		_ = m.View()
		if n := m.rowsBuilt - built; n != 1 {
			t.Errorf("one frame made the rows %d times", n)
		}
	}
	slices.Sort(times)
	return times[len(times)/2]
}

// runQuick runs the commands of cmd and feeds their messages into the model; a command that does not end in 30 ms
// (the timer of the next tick) is dropped.
func runQuick(t *testing.T, m *model, cmd tea.Cmd) {
	t.Helper()
	if cmd == nil {
		return
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case msg := <-done:
		if b, ok := msg.(tea.BatchMsg); ok {
			for _, c := range b {
				runQuick(t, m, c)
			}
			return
		}
		if msg != nil {
			_, next := m.Update(msg)
			runQuick(t, m, next)
		}
	case <-time.After(30 * time.Millisecond):
	}
}

// TestIdleServerCalls (R6, TUI-11): after a minute without a key, an open TUI makes at most 2 server calls in a
// minute; the first key refreshes at once. A TUI without the focus of the terminal makes none; the focus refreshes.
func TestIdleServerCalls(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	clock := now
	m.o.Now, m.o.Interval = func() time.Time { return clock }, 5*time.Second
	calls := func() int { return len(f.calls) + int(f.whoCalls.Load()) }
	tick := func() {
		clock = clock.Add(5 * time.Second)
		_, cmd := m.Update(tickMsg{})
		runQuick(t, m, cmd)
	}
	keys(t, m, "2")
	c0 := calls()
	for range 12 { // a minute in use: a refresh at each tick
		tick()
	}
	if n := calls() - c0; n < 12 {
		t.Fatalf("%d server calls in a minute of use", n)
	}
	c0 = calls()
	for range 120 { // 10 minutes without a key
		tick()
	}
	if n := calls() - c0; n > 20 {
		t.Fatalf("%d server calls in 10 idle minutes (at most 2 in a minute)", n)
	}
	c0 = calls()
	run(t, m, keyMsg("j"))
	if calls() == c0 {
		t.Fatal("the first key after the idle time did not refresh")
	}
	// Without the focus of the terminal: no server call; the focus refreshes.
	run(t, m, tea.BlurMsg{})
	c0 = calls()
	for range 120 {
		tick()
	}
	if n := calls() - c0; n != 0 {
		t.Fatalf("%d server calls without the focus", n)
	}
	run(t, m, tea.FocusMsg{})
	if calls() == c0 {
		t.Fatal("the focus did not refresh")
	}
	if !m.View().ReportFocus {
		t.Fatal("the view does not ask for the focus events")
	}
}

package tray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/hint"
)

type fakeBackend struct {
	mu       sync.Mutex
	st       *localv1.GetStatusResponse
	watch    bool // the agent has WatchStatus
	changed  chan struct{}
	exits    []string
	closes   int
	fail     error  // the error of SetExit and CloseAll
	watchErr error  // the error of Watch
	switches []bool // the calls of SetConnected
	ended    int    // the calls of EndDebug (release 0.40)
	endErr   error  // the error of EndDebug
	stops    int    // the calls of StopAllServices (plan 61)
	admins   int    // the calls of Admin
}

func (f *fakeBackend) StopAllServices(context.Context) ([]string, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
	return []string{"dev"}, nil, f.fail
}

func (f *fakeBackend) EndDebug(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended++
	return f.endErr
}

func (f *fakeBackend) SetConnected(_ context.Context, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.switches = append(f.switches, on)
	return f.fail
}

func (f *fakeBackend) Watch(ctx context.Context, known string, _ time.Duration) (*localv1.GetStatusResponse, string, error) {
	if !f.watch {
		return nil, "", ErrNoWatch
	}
	if f.watchErr != nil {
		return nil, "", f.watchErr
	}
	if known != "" {
		select {
		case <-f.changed:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, "h" + time.Now().String(), nil
}

func (f *fakeBackend) Status(context.Context) (*localv1.GetStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.st == nil {
		return nil, errors.New("no agent")
	}
	return f.st, nil
}

func (f *fakeBackend) Admin(context.Context) (bool, int, int, int64, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.admins++
	return true, 1, 0, 0, "home"
}

func (f *fakeBackend) SetExit(_ context.Context, sel string) error {
	f.mu.Lock()
	f.exits = append(f.exits, sel)
	f.mu.Unlock()
	return f.fail
}

func (f *fakeBackend) CloseAll(context.Context) ([]string, error) {
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	return []string{"nas"}, nil
}

type fakeUI struct {
	mu    sync.Mutex
	views []View
	notes []Notification
}

func (u *fakeUI) Show(v View, _ bool) error {
	u.mu.Lock()
	u.views = append(u.views, v)
	u.mu.Unlock()
	return nil
}

func (u *fakeUI) Notify(n Notification) error {
	u.mu.Lock()
	u.notes = append(u.notes, n)
	u.mu.Unlock()
	return nil
}

func (u *fakeUI) last() (View, []Notification) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.views) == 0 {
		return View{}, nil
	}
	return u.views[len(u.views)-1], append([]Notification(nil), u.notes...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("no %s", what)
}

// TestRun (release 0.29, plan 37): the icon follows the status of the long-poll at once; the admin work is a
// notification; the menu actions reach the agent; quit ends the loop; an older agent is polled.
func TestRun(t *testing.T) {
	for _, watch := range []bool{true, false} {
		b := &fakeBackend{st: connected(), watch: watch, changed: make(chan struct{}, 1)}
		ui := &fakeUI{}
		actions := make(chan Action)
		opened := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			done <- Run(context.Background(), b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} },
				Open: func(p string) error { opened <- p; return nil }, Poll: 20 * time.Millisecond})
		}()
		waitFor(t, "connected icon", func() bool { v, _ := ui.last(); return v.IconName() == "connected" })
		waitFor(t, "admin notification", func() bool {
			_, ns := ui.last()
			for _, n := range ns {
				if n.Key == "proposals" {
					return true
				}
			}
			return false
		})
		// The renewal is refused: the icon gets the warning at once (the long-poll), with a notification.
		b.mu.Lock()
		st := connected()
		st.RenewalRefused, st.UserDevice = "idle", true
		b.st = st
		b.mu.Unlock()
		b.changed <- struct{}{}
		waitFor(t, "warning icon", func() bool { v, _ := ui.last(); return v.IconName() == "connected-warn" })
		actions <- Action{"exit", "off"}
		actions <- Action{"reconnect", ""}
		actions <- Action{"open", "account"}
		if p := <-opened; p != "account" {
			t.Errorf("open: %s", p)
		}
		waitFor(t, "exit and reconnect", func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return len(b.exits) == 1 && b.exits[0] == "off" && b.closes == 1
		})
		actions <- Action{"quit", ""}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// TestRunRefused (plan 42 step e): the agent refuses this user (polkit; CodePermissionDenied): the view has no warning
// sign.
func TestRunRefused(t *testing.T) {
	b := &fakeBackend{watch: true, changed: make(chan struct{}, 1),
		watchErr: connect.NewError(connect.CodePermissionDenied, errors.New("agent: polkit refused org.magrathea.agent.use"))}
	ui := &fakeUI{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, make(chan Action), Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	waitFor(t, "a view", func() bool { v, _ := ui.last(); return v.Title != "" })
	if v, _ := ui.last(); v.IconName() != "disconnected" || !strings.Contains(v.Title, hint.RefusedNext) {
		t.Errorf("icon %s, title %q", v.IconName(), v.Title)
	}
	cancel()
	<-done
}

// TestRunRefusedDial (plan 52 step k): the socket or the pipe refuses the connect of this user (Windows: only the user
// who joined and an elevated administrator; Unix: the mode of the socket). The tray says that this user can not use
// it, with the next step of the platform, not "the agent does not answer".
func TestRunRefusedDial(t *testing.T) {
	b := &fakeBackend{watch: true, changed: make(chan struct{}, 1),
		watchErr: connect.NewError(connect.CodeUnavailable, &os.PathError{Op: "open", Path: "agent", Err: os.ErrPermission})}
	ui := &fakeUI{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, make(chan Action), Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	waitFor(t, "a view", func() bool { v, _ := ui.last(); return v.Title != "" })
	if v, _ := ui.last(); !v.Refused || !strings.Contains(v.Title, hint.RefusedNext) || strings.Contains(v.Title, "does not answer") {
		t.Errorf("refused %v, title %q", v.Refused, v.Title)
	}
	cancel()
	<-done
}

// TestRunErrorTexts (S-38, SR-2026-12-02): a notification of a failed action has a fixed text, not the error of the
// agent (it names peers, for example "close the tunnel to phone.bob"; the lock screen can show a notification).
func TestRunErrorTexts(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1),
		fail: errors.New("close the tunnel to phone.bob: refused")}
	ui := &fakeUI{}
	actions := make(chan Action, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	actions <- Action{"reconnect", ""}
	actions <- Action{"exit", "eu-1"}
	waitFor(t, "two notifications", func() bool {
		_, ns := ui.last()
		n := 0
		for _, x := range ns {
			if x.Key == "reconnect" || x.Key == "exit-action" {
				n++
			}
		}
		return n == 2
	})
	_, ns := ui.last()
	for _, n := range ns {
		if strings.Contains(n.Body, "phone.bob") {
			t.Errorf("the notification %q names a peer: %q", n.Key, n.Body)
		}
	}
	cancel()
	<-done
}

// TestEndDebugText (S-210, SR-2026-12-09): when the session ended on the device and only the report to the node
// failed, the notification says that it ended on this device (not "did not end").
func TestEndDebugText(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1),
		endErr: errors.New("failed_precondition: the session is off on this device; the report to the node failed (the " +
			"node ends it at its time): unavailable")}
	ui := &fakeUI{}
	actions := make(chan Action, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	actions <- Action{"end-debug", ""}
	waitFor(t, "the notification", func() bool {
		_, ns := ui.last()
		return slices.ContainsFunc(ns, func(n Notification) bool { return n.Key == "debug-action" })
	})
	_, ns := ui.last()
	for _, n := range ns {
		if n.Key == "debug-action" && (strings.Contains(n.Body, "did not end") || !strings.Contains(n.Body, "ended on this device")) {
			t.Errorf("the text: %q", n.Body)
		}
	}
	cancel()
	<-done
}

// TestStopAllServicesAction (plan 61 §8): the item calls StopAllServices and says the number in a notification.
func TestStopAllServicesAction(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1)}
	ui := &fakeUI{}
	actions := make(chan Action, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	actions <- Action{"stop-services", ""}
	waitFor(t, "the notification", func() bool {
		_, ns := ui.last()
		return slices.ContainsFunc(ns, func(n Notification) bool { return n.Key == "stop-services" })
	})
	_, ns := ui.last()
	for _, n := range ns {
		if n.Key == "stop-services" && n.Body != "1 service stopped." {
			t.Errorf("the text: %q", n.Body)
		}
	}
	b.mu.Lock()
	if b.stops != 1 {
		t.Errorf("the calls: %d", b.stops)
	}
	b.mu.Unlock()
	cancel()
	<-done
}

// TestRunWaitsForStatus (the owner, 2026-12-09): the first icon and menu wait for the first status of the agent (the
// admin data can come first): a tray host reads the menu at the registration. Without an answer of the agent, the icon
// comes after FirstShowWait.
func TestRunWaitsForStatus(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1), watchErr: errors.New("hold")}
	release := make(chan struct{})
	slow := &slowWatch{fakeBackend: b, release: release}
	ui := &fakeUI{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = Run(ctx, slow, ui, make(chan Action), Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil },
			FirstShowWait: time.Minute})
	}()
	time.Sleep(200 * time.Millisecond) // the admin data is there; the status is not
	ui.mu.Lock()
	n := len(ui.views)
	ui.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d views before the first status", n)
	}
	close(release)
	waitFor(t, "the first view with the status", func() bool { v, _ := ui.last(); return v.IconName() == "connected" })
	ui.mu.Lock()
	first := ui.views[0]
	ui.mu.Unlock()
	if first.IconName() != "connected" {
		t.Errorf("the first view: %s", first.IconName())
	}
}

// slowWatch answers the first Watch only after release.
type slowWatch struct {
	*fakeBackend
	release chan struct{}
}

func (s *slowWatch) Watch(ctx context.Context, known string, d time.Duration) (*localv1.GetStatusResponse, string, error) {
	select {
	case <-s.release:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	s.fakeBackend.mu.Lock()
	st := s.fakeBackend.st
	s.fakeBackend.mu.Unlock()
	if known != "" {
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	return st, "h1", nil
}

// TestRunAgentErrorLog (U05): the error of the agent socket goes to the log once for each change, not into the texts
// and not at each poll.
func TestRunAgentErrorLog(t *testing.T) {
	b := &fakeBackend{watch: true, changed: make(chan struct{}, 1),
		watchErr: errors.New("dial unix /run/magrathea-agent/agent.sock: connect: connection refused")}
	ui := &fakeUI{}
	var buf syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, make(chan Action), Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil },
			Poll: 5 * time.Millisecond, Log: slog.New(slog.NewTextHandler(&buf, nil))})
	}()
	waitFor(t, "a view", func() bool { v, _ := ui.last(); return v.Title != "" })
	time.Sleep(100 * time.Millisecond) // some polls
	cancel()
	<-done
	if n := strings.Count(buf.String(), "connection refused"); n != 1 {
		t.Errorf("the error in the log %d times:\n%s", n, buf.String())
	}
	if v, _ := ui.last(); strings.Contains(v.Title+fmt.Sprint(v.Attention), "connection refused") {
		t.Errorf("the error in the view: %+v", v)
	}
}

// syncBuffer is a bytes.Buffer for a log of another goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// TestRunOpenFails (U06): when the web GUI or the browser does not start, a notification with a fixed text says it
// (the error goes to the log); it has no page.
func TestRunOpenFails(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1)}
	ui := &fakeUI{}
	actions := make(chan Action, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error {
			return errors.New("no browser with an app mode (chromium, google-chrome, brave, microsoft-edge)")
		}})
	}()
	actions <- Action{"open", "start"}
	waitFor(t, "the notification", func() bool {
		_, ns := ui.last()
		return slices.ContainsFunc(ns, func(n Notification) bool { return n.Key == "open-action" })
	})
	_, ns := ui.last()
	for _, n := range ns {
		if n.Key == "open-action" && (n.Title != "Magrathea: the window did not open" || n.Page != "" ||
			!strings.Contains(n.Body, "magrathea gui") || strings.Contains(n.Body, "chromium")) {
			t.Errorf("the notification: %+v", n)
		}
	}
	cancel()
	<-done
}

// TestRunOpenNoAgent (TRAY-02, plan 67 B17): a click on the icon while the agent does not answer: the notification
// gives the next step (start the agent), not "Run magrathea gui in a terminal".
func TestRunOpenNoAgent(t *testing.T) {
	b := &fakeBackend{watch: true, changed: make(chan struct{}, 1), watchErr: errors.New("connection refused")}
	ui := &fakeUI{}
	actions := make(chan Action, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Poll: time.Hour,
			Open: func(string) error { return errors.New("dial: connection refused") }})
	}()
	waitFor(t, "a view", func() bool { v, _ := ui.last(); return v.NoAgent })
	actions <- Action{"open", "start"}
	waitFor(t, "the notification", func() bool {
		_, ns := ui.last()
		return slices.ContainsFunc(ns, func(n Notification) bool { return n.Key == "open-action" })
	})
	_, ns := ui.last()
	for _, n := range ns {
		if n.Key == "open-action" && (!strings.Contains(n.Body, "The Magrathea agent does not answer") ||
			!strings.Contains(n.Body, hint.StartAgent) || strings.Contains(n.Body, "magrathea gui")) {
			t.Errorf("the notification: %+v", n)
		}
	}
	cancel()
	<-done
}

// blockBackend holds SetConnected until release (or the end of its context), and EndDebug until the end of its
// context.
type blockBackend struct {
	*fakeBackend
	release chan struct{}
}

func (b *blockBackend) SetConnected(ctx context.Context, on bool) error {
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.fakeBackend.SetConnected(ctx, on)
}

func (b *blockBackend) EndDebug(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// TestRunActionNotBlocking (TRAY-01, plan 67 B9 and the target R2): a menu action runs outside the loop of the tray.
// In 200 ms its item shows a busy text and is disabled; the icon still follows the status while the action runs; the
// end of the action enables the item again. Each action has a deadline.
func TestRunActionNotBlocking(t *testing.T) {
	defer func(d map[string]time.Duration) { actionTimeouts = d }(actionTimeouts)
	actionTimeouts = map[string]time.Duration{"switch": time.Minute, "end-debug": 50 * time.Millisecond}
	st := connected()
	st.DisconnectPermitted = true
	b := &blockBackend{fakeBackend: &fakeBackend{st: st, watch: true, changed: make(chan struct{}, 1)},
		release: make(chan struct{})}
	ui := &fakeUI{}
	actions := make(chan Action, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil }})
	}()
	waitFor(t, "connected icon", func() bool { v, _ := ui.last(); return v.IconName() == "connected" })
	start := time.Now()
	actions <- Action{"disconnect", ""}
	waitFor(t, "the busy item", func() bool {
		v, _ := ui.last()
		d, _ := Menu(v, false).Find(24)
		return d.Label == "Disconnecting…" && !d.Enabled
	})
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("the busy text after %v", d)
	}
	// The loop is free: a new status shows while the action runs.
	b.mu.Lock()
	st2 := connected()
	st2.DisconnectPermitted, st2.Updates = true, []*localv1.LocalUpdate{{}}
	b.st = st2
	b.mu.Unlock()
	b.changed <- struct{}{}
	waitFor(t, "the new status during the action", func() bool { v, _ := ui.last(); return v.IconName() == "connected-warn" })
	if v, _ := ui.last(); v.Busy["switch"] == "" {
		t.Errorf("the busy state ended before the action: %+v", v.Busy)
	}
	close(b.release)
	waitFor(t, "the end of the action", func() bool {
		v, _ := ui.last()
		d, _ := Menu(v, false).Find(24)
		return d.Label == "Disconnect" && d.Enabled
	})
	// A deadline: an action that does not end gives its failure after the deadline.
	b.mu.Lock()
	st3 := connected()
	st3.DebugAdminUntilMs = time.Now().Add(time.Hour).UnixMilli()
	b.st = st3
	b.mu.Unlock()
	b.changed <- struct{}{}
	actions <- Action{"end-debug", ""}
	waitFor(t, "the failure after the deadline", func() bool {
		_, ns := ui.last()
		return slices.ContainsFunc(ns, func(n Notification) bool {
			return n.Key == "debug-action" && strings.Contains(n.Body, "did not end")
		})
	})
	cancel()
	<-done
}

// TestRunAdminNow (plan 67 B7, TRAY-07): after a login in the GUI of the tray, the admin poll runs at once, not after
// the interval: "Changes" is enabled without a wait.
func TestRunAdminNow(t *testing.T) {
	b := &fakeBackend{st: connected(), watch: true, changed: make(chan struct{}, 1)}
	ui := &fakeUI{}
	actions := make(chan Action)
	now := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = Run(ctx, b, ui, actions, Options{Prefs: func() Prefs { return Prefs{} }, Open: func(string) error { return nil },
			AdminPoll: time.Hour, AdminNow: now})
	}()
	admins := func() int { b.mu.Lock(); defer b.mu.Unlock(); return b.admins }
	waitFor(t, "the first admin poll", func() bool { return admins() == 1 })
	now <- struct{}{}
	waitFor(t, "the admin poll after the login", func() bool { return admins() == 2 })
}

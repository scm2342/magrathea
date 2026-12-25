//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/gui"
)

// TestAutostartEntry (S-40, SR-2026-12-02): the program and the arguments of Exec= have the quotes of the Desktop
// Entry Specification, and the entry keeps the flags.
func TestAutostartEntry(t *testing.T) {
	e := autostartEntry("/home/a b/bin/magrathea", []string{"-browser=default", "-socket=/run/x y.sock"})
	want := `Exec="/home/a b/bin/magrathea" tray "-browser=default" "-socket=/run/x y.sock"` + "\n"
	if !strings.Contains(e, want) {
		t.Errorf("the entry:\n%s\nwant the line %s", e, want)
	}
	if got := desktopQuote(`a"b$c\d%e`); got != `"a\\"b\\$c\\\\d%%e"` {
		t.Errorf("the quote: %s", got)
	}
	if got := desktopQuote("/usr/bin/magrathea"); got != "/usr/bin/magrathea" {
		t.Errorf("a plain path: %s", got)
	}
}

// TestRemoveAutostart: `magrathea tray -remove-autostart` removes the entry of -install-autostart (Linux: the desktop
// entry; macOS: the LaunchAgent); without an entry it says so.
func TestRemoveAutostart(t *testing.T) {
	// Hermetic: the LaunchAgent of all users of an installation on the host is not there for the test (the override of
	// it has its own test, TestOverrideSystemTray).
	old := systemFileExists
	systemFileExists = func(string) bool { return false }
	t.Cleanup(func() { systemFileExists = old })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := installAutostart(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, removed, err := removeAutostart()
	if err != nil || !removed || got != path {
		t.Fatalf("remove: %q %v %v (installed %q)", got, removed, err, path)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the entry stays: %v", err)
	}
	if _, removed, err := removeAutostart(); err != nil || removed {
		t.Errorf("a second remove: %v %v", removed, err)
	}
}

// TestTrayUsageText: the help names the menu item "Desktop settings…" and has no release numbers (no history in a
// user text).
func TestTrayUsageText(t *testing.T) {
	if strings.Contains(trayUsage, "release") || !strings.Contains(trayUsage, `"Desktop settings…"`) {
		t.Errorf("the help of magrathea tray:\n%s", trayUsage)
	}
}

// TestTrayGUIAfterJoin (the field test on a Mac, 2026-12-13): the tray keeps its web GUI between two clicks, but not
// across a join. The GUI of a device that did not join serves only the page "Join a network"; after the join, the
// item "Log in" opened /login there: "404 page not found". Each open checks the state of the device and replaces a GUI
// of the other state (also after "Forget network").
func TestTrayGUIAfterJoin(t *testing.T) {
	app := &trayApp{}
	var made []bool
	stopped := 0
	mk := func(joined bool) (*gui.Server, context.CancelFunc, error) {
		made = append(made, joined)
		return new(gui.Server), func() { stopped++ }, nil
	}
	first, err := app.guiFor(false, mk)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := app.guiFor(false, mk); again != first || len(made) != 1 {
		t.Fatalf("the second open before the join: a new GUI (%v)", made)
	}
	joined, _ := app.guiFor(true, mk)
	if joined == first || stopped != 1 || !slices.Equal(made, []bool{false, true}) {
		t.Fatalf("after the join: the same GUI %v, %d stopped, made %v", joined == first, stopped, made)
	}
	if again, _ := app.guiFor(true, mk); again != joined || len(made) != 2 {
		t.Fatalf("the second open after the join: a new GUI (%v)", made)
	}
	if forgot, _ := app.guiFor(false, mk); forgot == joined || stopped != 2 {
		t.Fatalf("after Forget network: the same GUI %v, %d stopped", forgot == joined, stopped)
	}
}

// TestAutostartHint (the field test on a Mac): -remove-autostart removes only the entry of the user. When the
// installation starts the tray for all users, it says how the user stops it for the own session.
func TestAutostartHint(t *testing.T) {
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	if h := autostartHint("darwin", 501, yes); !strings.Contains(h, "/Library/LaunchAgents/org.magrathea.tray.plist") ||
		!strings.Contains(h, "launchctl disable gui/501/org.magrathea.tray") {
		t.Errorf("macOS: %q", h)
	}
	if h := autostartHint("linux", 1000, yes); !strings.Contains(h, "/etc/xdg/autostart/magrathea-tray.desktop") ||
		!strings.Contains(h, "[Desktop Entry]") || !strings.Contains(h, "Hidden=true") { // S-311
		t.Errorf("Linux: %q", h)
	}
	if h := autostartHint("linux", 1000, no); h != "" {
		t.Errorf("no entry for all users: %q", h)
	}
}

// TestTrayJoinedStopsOnlyItsGUI (S-306, SR-2026-12-13c): the join GUI calls its Joined function 2 s after the join.
// When a click of the tray replaced the GUI in between, the function must not stop the new GUI.
func TestTrayJoinedStopsOnlyItsGUI(t *testing.T) {
	app := &trayApp{}
	stopped := map[string]int{}
	old, newer := new(gui.Server), new(gui.Server)
	app.gui, app.guiStop = newer, func() { stopped["new"]++ }
	app.stopGUIOf(old)
	if stopped["new"] != 0 || app.gui != newer {
		t.Fatalf("the Joined function of the old GUI stopped the new one")
	}
	app.stopGUIOf(newer)
	if stopped["new"] != 1 || app.gui != nil {
		t.Fatalf("the own GUI did not stop: %v", stopped)
	}
}

// TestWinCommandLine (plan 52 step i): the value of the Run key is a command line of Windows: a path with a space,
// an empty argument, quotes and backslashes before a quote survive the parse of the C runtime (CommandLineToArgvW).
func TestWinCommandLine(t *testing.T) {
	got := winCommandLine(`C:\Program Files\Magrathea\magrathea.exe`, []string{"tray", "-browser=default", "",
		`a"b`, `C:\dir with space\`, `x\\"y`})
	want := `"C:\Program Files\Magrathea\magrathea.exe" tray -browser=default "" a\"b "C:\dir with space\\" x\\\\\"y`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// TestTrayAfterJoin (TRAY-12, plan 67 B17): after a join from the tray, the join page promises the GUI of the device
// in a new window, and the menu kept "Join a network…" for up to 10 s. Now the tray waits until the agent of the
// joined device answers, ends the wait of the status loop at once, and opens the GUI of the device.
func TestTrayAfterJoin(t *testing.T) {
	defer func(d time.Duration) { joinReadyStep = d }(joinReadyStep)
	joinReadyStep = time.Millisecond
	app := &trayApp{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	tries := 0
	ready := func(context.Context) bool { tries++; return tries >= 3 }
	var opened []string
	app.afterJoin(context.Background(), ready, func(p string) error { opened = append(opened, p); return nil })
	if tries != 3 || !slices.Equal(opened, []string{"start"}) {
		t.Errorf("%d tries, opened %v", tries, opened)
	}
	select {
	case <-app.wakeCh():
	default:
		t.Error("the wait of the status loop did not end")
	}
	// The wait of the status loop for a device that did not join ends at the wake.
	app.wake()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	app.waitNotJoined(ctx, 10*time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the wait after the wake: %v", d)
	}
}

// countAdmin is the admin client of the tray poll with the number of the server calls.
type countAdmin struct {
	session bool
	calls   int
	fail    error // the error of Waiting
}

func (c *countAdmin) HasSession() bool { return c.session }

func (c *countAdmin) WhoAmI(context.Context) (*apiv1.WhoAmIResponse, error) {
	c.calls++
	return &apiv1.WhoAmIResponse{UserId: "u1", Roles: []string{"admin"}, NetworkName: "home",
		Session: &signv1.Session{ExpiresMs: 1}}, nil
}

func (c *countAdmin) Waiting(context.Context, string) (admin.Waiting, error) {
	c.calls++
	if c.fail != nil {
		return admin.Waiting{}, c.fail
	}
	return admin.Waiting{Devices: 1, Proposals: 2}, nil
}

// TestTrayAdminPollRate (plan 67 R6): an idle tray makes at most 2 server calls in a minute: the admin poll each
// minute asks WhoAmI, and the lists only each second time (the last counts stay in between); without a session it
// makes no server call.
func TestTrayAdminPollRate(t *testing.T) {
	app := &trayApp{}
	c := &countAdmin{session: true}
	now := time.Unix(1000, 0)
	for i := 0; i < 10; i++ {
		admin, _, pending, _, _ := app.adminData(context.Background(), c, now)
		if !admin || pending != 1 {
			t.Fatalf("poll %d: admin %v, pending %d", i, admin, pending)
		}
		now = now.Add(time.Minute)
	}
	if c.calls > 20 {
		t.Errorf("%d server calls in 10 minutes", c.calls)
	}
	none := &countAdmin{}
	if admin, _, _, _, _ := app.adminData(context.Background(), none, now); admin || none.calls != 0 {
		t.Errorf("without a session: admin %v, %d server calls", admin, none.calls)
	}
}

// TestTrayAdminKeepsCounts (plan 67 B7, question 586): the badge comes from one count call; when it fails, the last
// good counts stay, and the next poll asks again.
func TestTrayAdminKeepsCounts(t *testing.T) {
	app := &trayApp{}
	c := &countAdmin{session: true}
	now := time.Unix(1000, 0)
	if _, waiting, pending, _, _ := app.adminData(context.Background(), c, now); waiting != 2 || pending != 1 {
		t.Fatalf("the counts: %d %d", waiting, pending)
	}
	c.fail = errors.New("the server nodes do not answer")
	now = now.Add(trayListsEvery)
	if _, waiting, pending, _, _ := app.adminData(context.Background(), c, now); waiting != 2 || pending != 1 {
		t.Errorf("after an error: %d %d, want the last counts 2 1", waiting, pending)
	}
	c.fail, c.calls = nil, 0
	app.adminData(context.Background(), c, now.Add(time.Second))
	if c.calls != 2 {
		t.Errorf("the poll after an error: %d server calls, want 2 (WhoAmI and the counts)", c.calls)
	}
}

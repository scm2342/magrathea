//go:build !magrathea_agent

package main

// magrathea tray (release 0.29, plan 37, ADR-0061): the desktop app for Linux. A tray icon with a menu, notifications,
// and the local web GUI as its window. It runs in the session of the user (not as root) and uses the agent socket
// and the session file of the user, as the CLI.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/gui"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/tray"
)

const trayUsage = `usage: magrathea tray [-socket <agent socket>] [-dir <dir>] [-browser auto|app|default]
                      [-install-autostart | -remove-autostart]

The desktop app: a tray icon (grey: not connected; in color: connected; a warning sign: something needs your
attention), its menu, notifications, and the web GUI as its window (in the browser). The menu item
"Desktop settings…" selects the notifications and what a disconnect in the network menu does. GNOME shows the
icon only with the AppIndicator extension.
  -browser            the window of the web GUI: auto (an app window when a browser with an app mode is
                      installed, else the default browser), app (only an app window) or default (the default
                      browser)
  -install-autostart  start the tray with the desktop session (Linux: ~/.config/autostart/magrathea-tray.desktop;
                      macOS: ~/Library/LaunchAgents/org.magrathea.tray.user.plist; Windows: the value Magrathea
                      of HKCU\Software\Microsoft\Windows\CurrentVersion\Run), and stop
  -remove-autostart   remove that entry, and stop
`

// appBrowsers are browsers with an app mode (a window without tabs and address bar).
var appBrowsers = []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave", "microsoft-edge"}

func trayMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	dir := fs.String("dir", clientDefaultDir(), "state `dir`ectory of the agent of this device")
	socket := fs.String("socket", "", "agent socket `file` (default: the agent of magrathea up, else "+defaultSocket+")")
	browser := fs.String("browser", "auto", "the window: app (a browser in the app mode), default (the default browser), auto (app when one is installed)")
	autostart := fs.Bool("install-autostart", false, "start the tray with the desktop session, and stop")
	noAutostart := fs.Bool("remove-autostart", false, "remove the entry of -install-autostart, and stop")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprint(stderr, trayUsage)
			return 2
		}
		if os.Geteuid() == 0 {
			fmt.Fprintln(stderr, "magrathea tray: run it as your user, not as root")
			return 2
		}
		if *autostart && *noAutostart {
			fmt.Fprint(stderr, trayUsage)
			return 2
		}
		if *noAutostart {
			path, removed, err := removeAutostart()
			switch {
			case err != nil:
				fmt.Fprintf(stderr, "magrathea tray: %v\n", err)
				return 1
			case removed:
				fmt.Fprintf(stdout, "The tray does not start with the desktop session any more (%s removed).\n", path)
			default:
				fmt.Fprintf(stdout, "No autostart entry of the tray (%s).\n", path)
			}
			exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
			if h := autostartHint(goruntime.GOOS, os.Getuid(), exists); h != "" {
				fmt.Fprintln(stdout, h)
			}
			return 0
		}
		if *autostart {
			var args []string // S-40: the entry keeps the flags of this command line
			fs.Visit(func(f *flag.Flag) {
				if f.Name != "install-autostart" && f.Name != "remove-autostart" {
					args = append(args, "-"+f.Name+"="+f.Value.String())
				}
			})
			path, err := installAutostart(args)
			if err != nil {
				fmt.Fprintf(stderr, "magrathea tray: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "The tray starts with the next desktop session (%s).\n", path)
			return 0
		}
		log := slog.New(slog.NewTextHandler(trayLogOutput(stderr), &slog.HandlerOptions{Level: slog.LevelInfo}))
		t := &trayApp{dir: *dir, socket: frontendSocket(*socket), browser: *browser, log: log}
		if err := t.run(); err != nil {
			fmt.Fprintf(stderr, "magrathea tray: %v\n", err)
			return 1
		}
		return 0
	}
}

func trayCommand() *command {
	return &command{name: "tray", setup: trayMain, usage: trayUsage}
}

// trayApp is the tray of this user: the backend of the loop, the preferences, and the web GUI of the window.
type trayApp struct {
	dir, socket, browser string
	log                  *slog.Logger

	mu        sync.Mutex
	prefs     tray.Prefs
	prefsPath string
	gui       *gui.Server
	guiStop   context.CancelFunc
	guiJoined bool   // the state of the device when gui started
	osUser    string // the user of the tray as the agent sees it (from the last dial)
	wakeC     chan struct{}
	adminNow  chan struct{} // a login in the GUI of the tray (TRAY-07)

	// The last counts of the admin poll (plan 67 R6): the time of the lists and the user. adminMu, not mu: the poll
	// can wait 20 s for the server nodes.
	adminMu          sync.Mutex
	waiting, pending int
	listsAt          time.Time
	listsUser        string
}

// adminNowCh starts the admin poll at once (TRAY-07).
func (t *trayApp) adminNowCh() chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.adminNow == nil {
		t.adminNow = make(chan struct{}, 1)
	}
	return t.adminNow
}

// loggedIn is a login in the GUI of the tray: the admin poll runs at once, so that "Changes" does not wait for the
// interval (TRAY-07).
func (t *trayApp) loggedIn() {
	select {
	case t.adminNowCh() <- struct{}{}:
	default:
	}
}

// wakeCh ends the wait of the status loop for a device that did not join (TRAY-12).
func (t *trayApp) wakeCh() chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wakeC == nil {
		t.wakeC = make(chan struct{}, 1)
	}
	return t.wakeC
}

func (t *trayApp) wake() {
	select {
	case t.wakeCh() <- struct{}{}:
	default:
	}
}

// joinReadyStep and joinReadyWait: after a join, the tray asks the agent of the joined device at this interval, at
// most for this time.
var (
	joinReadyStep = 500 * time.Millisecond
	joinReadyWait = 30 * time.Second
)

// afterJoin (TRAY-12) runs after a join on the page of the tray: when the agent of the joined device answers (ready),
// the status loop gets the new state at once, and the GUI of the device opens (the join page says so).
func (t *trayApp) afterJoin(ctx context.Context, ready func(context.Context) bool, open func(string) error) {
	for end := time.Now().Add(joinReadyWait); !ready(ctx) && time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return
		case <-time.After(joinReadyStep):
		}
	}
	t.wake()
	if err := open("start"); err != nil {
		t.log.Warn("open the web GUI after the join", "error", err)
	}
}

// agentReady reports whether the agent of a joined device answers.
func (t *trayApp) agentReady(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s, err := admin.DialSocket(ctx, t.socket)
	if err != nil {
		return false
	}
	_, err = s.Status(ctx)
	return err == nil
}

func (t *trayApp) run() error {
	path, err := tray.PrefsPath()
	if err != nil {
		return err
	}
	t.prefsPath = path
	if t.prefs, err = tray.LoadPrefs(path); err != nil {
		t.log.Warn("the preferences of the tray (the defaults apply)", "file", path, "error", err)
	}
	actions := make(chan tray.Action, 8)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	defer t.stopGUI()
	return t.runUI(ctx, actions, tray.Options{Log: t.log, Open: t.open,
		Prefs: func() tray.Prefs { t.mu.Lock(); defer t.mu.Unlock(); return t.prefs },
		User:  func() string { t.mu.Lock(); defer t.mu.Unlock(); return t.osUser }, AdminNow: t.adminNowCh()})
}

// stopGUI stops the web GUI of the tray, if it runs.
func (t *trayApp) stopGUI() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.guiStop != nil {
		t.guiStop()
		t.guiStop = nil
	}
}

func (t *trayApp) dial(ctx context.Context) (*admin.Socket, error) {
	s, err := admin.DialSocket(ctx, t.socket)
	if err == nil {
		if _, _, u, err := s.Identity(ctx); err == nil {
			t.mu.Lock()
			t.osUser = u
			t.mu.Unlock()
		}
	}
	return s, err
}

// Watch is WatchStatus of the agent socket.
func (t *trayApp) Watch(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error) {
	s, err := t.dial(ctx)
	if err != nil {
		if st, ok := t.notJoined(ctx, wait); ok {
			return st, "not-joined", nil
		}
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, wait+15*time.Second)
	defer cancel()
	st, h, err := s.WatchStatus(ctx, known, wait)
	if errors.Is(err, admin.ErrNoWatch) {
		return nil, "", tray.ErrNoWatch
	}
	return st, h, err
}

func (t *trayApp) Status(ctx context.Context) (*localv1.GetStatusResponse, error) {
	s, err := t.dial(ctx)
	if err != nil {
		if st, ok := t.notJoined(ctx, 0); ok {
			return st, nil
		}
		return nil, err
	}
	return s.Status(ctx)
}

// Admin reads the admin data with the session of the user (the session file, as the CLI).
func (t *trayApp) Admin(ctx context.Context) (bool, int, int, int64, string) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, err := openClient(t.dir, t.socket)
	if err != nil {
		return false, 0, 0, 0, ""
	}
	return t.adminData(ctx, trayAdminClient{c}, time.Now())
}

// trayAdmin is the part of the admin client that the admin poll of the tray uses.
type trayAdmin interface {
	HasSession() bool
	WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error)
	Waiting(ctx context.Context, userID string) (admin.Waiting, error)
}

type trayAdminClient struct{ *admin.Client }

func (c trayAdminClient) HasSession() bool { return c.Session != nil }

// trayListsEvery: the admin poll reads the counts of the badge at most at this interval; in between the last counts
// stay (plan 67 R6: an idle tray makes at most 2 server calls in a minute).
const trayListsEvery = 2 * time.Minute

// adminData is one admin poll: no server call without a session; WhoAmI; the counts (one call, plan 67 B7) only
// after trayListsEvery. When the counts fail, the last good counts stay, and the next poll asks again.
func (t *trayApp) adminData(ctx context.Context, c trayAdmin, now time.Time) (bool, int, int, int64, string) {
	t.adminMu.Lock()
	defer t.adminMu.Unlock()
	if !c.HasSession() {
		t.listsAt = time.Time{}
		return false, 0, 0, 0, ""
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		t.listsAt = time.Time{}
		return false, 0, 0, 0, ""
	}
	sessionMs := who.GetSession().GetExpiresMs()
	if who.GetSession() == nil || !readRoles(who.GetRoles()) {
		t.listsAt = time.Time{}
		return false, 0, 0, sessionMs, who.GetNetworkName()
	}
	if t.listsAt.IsZero() || now.Sub(t.listsAt) >= trayListsEvery || t.listsUser != who.GetUserId() {
		w, err := c.Waiting(ctx, who.GetUserId())
		switch {
		case err == nil:
			t.waiting, t.pending, t.listsAt, t.listsUser = w.Proposals, w.Devices, now, who.GetUserId()
		case t.listsUser != who.GetUserId(): // the counts of another user do not stay
			t.waiting, t.pending, t.listsAt, t.listsUser = 0, 0, time.Time{}, ""
		}
	}
	return true, t.waiting, t.pending, sessionMs, who.GetNetworkName()
}

func readRoles(roles []string) bool {
	for _, r := range roles {
		if slices.Contains(labels.ReadRoles, r) {
			return true
		}
	}
	return false
}

func (t *trayApp) SetExit(ctx context.Context, selection string) error {
	s, err := t.dial(ctx)
	if err != nil {
		return err
	}
	if selection == "" {
		selection = "default"
	}
	_, err = s.SetExit(ctx, selection)
	return err
}

func (t *trayApp) SetConnected(ctx context.Context, connected bool) error {
	s, err := t.dial(ctx)
	if err != nil {
		return err
	}
	return s.SetConnected(ctx, connected)
}

func (t *trayApp) EndDebug(ctx context.Context) error {
	s, err := t.dial(ctx)
	if err != nil {
		return err
	}
	_, err = s.EndDebug(ctx)
	return err
}

// StopAllServices stops the services that this device published (plan 61 §8).
func (t *trayApp) StopAllServices(ctx context.Context) (stopped, failed []string, err error) {
	s, err := t.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.Local().StopAllServices(ctx, connect.NewRequest(&localv1.StopAllServicesRequest{}))
	if err != nil {
		return nil, nil, err
	}
	return resp.Msg.GetStopped(), resp.Msg.GetFailed(), nil
}

func (t *trayApp) CloseAll(ctx context.Context) ([]string, error) {
	s, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	return s.CloseTunnel(ctx, "", true)
}

// open opens a page of the web GUI: the server runs in this process while the window is used (30 minutes after the
// last request it stops); each "Open" makes a new single-use link (plan 37 §3.5). The loop of the tray logs an error
// and gives a notification (U06).
func (t *trayApp) open(page string) error {
	s, err := t.guiServer()
	if err != nil {
		return fmt.Errorf("the web GUI: %w", err)
	}
	if err := t.openLink(s.NewLink(page)); err != nil {
		return fmt.Errorf("open the browser: %w", err)
	}
	return nil
}

func (t *trayApp) guiServer() (*gui.Server, error) {
	ob := admin.DialOnboard(t.socket)
	return t.guiFor(!notJoined(ob), func(joined bool) (*gui.Server, context.CancelFunc, error) {
		return t.newGUI(joined, ob)
	})
}

// guiFor gives the web GUI for the state joined of the device: the running one when it has this state, else a new
// one from mk (the old one stops). The GUI of a device that did not join has only the page "Join a network"; it
// stops itself after a join on its page, but not after a join elsewhere or before its page saw the end (the field
// test on a Mac: "Log in" opened /login there, "404 page not found").
func (t *trayApp) guiFor(joined bool, mk func(joined bool) (*gui.Server, context.CancelFunc, error)) (*gui.Server, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gui != nil && t.guiJoined == joined {
		return t.gui, nil
	}
	if t.guiStop != nil {
		t.guiStop()
	}
	t.gui, t.guiStop = nil, nil
	s, stop, err := mk(joined)
	if err != nil {
		return nil, err
	}
	t.gui, t.guiStop, t.guiJoined = s, stop, joined
	return s, nil
}

// stopGUIOf stops the web GUI s when it is still the GUI of the tray (S-306: the join GUI calls this 2 s after the
// join; a click in between already replaced it, and the new GUI must stay).
func (t *trayApp) stopGUIOf(s *gui.Server) {
	t.mu.Lock()
	var stop context.CancelFunc
	if t.gui == s {
		stop = t.guiStop
		t.gui, t.guiStop = nil, nil
	}
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// trayStopHint is the next step after the stop of the web GUI of the tray (the idle stop; GUI-10).
const trayStopHint = `open it again with "Open Magrathea" in the menu of the tray`

// newGUI starts a web GUI: the page "Join a network" (joined false), or the GUI of the joined device. t.mu is held.
func (t *trayApp) newGUI(joined bool, ob *admin.OnboardSocket) (*gui.Server, context.CancelFunc, error) {
	var s *gui.Server
	var err error
	if !joined {
		// Plan 40 step e: the page "Join a network"; after the join this GUI stops, and the next "Open" is the GUI of
		// the joined device.
		s, err = gui.New(nil, gui.Options{Onboard: ob, IdleStop: 30 * time.Minute, StopHint: trayStopHint, Log: t.log,
			Joined: func() {
				t.stopGUIOf(s)
				go t.afterJoin(context.Background(), t.agentReady, t.open) // TRAY-12
			}})
	} else {
		c, cerr := openClient(t.dir, t.socket)
		if cerr != nil {
			return nil, nil, cerr
		}
		s, err = gui.New(gui.AdminBackend(c), gui.Options{OnLogin: func() error { defer t.loggedIn(); return saveSession(c) }, IdleStop: 30 * time.Minute,
			StopHint: trayStopHint, Log: t.log, Desktop: t.desktop(), RulesTest: identityRulesTest})
	}
	if err != nil {
		return nil, nil, err
	}
	ls, err := s.Listen()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		if err := s.Serve(ctx, ls); err != nil {
			t.log.Warn("the web GUI stopped", "error", err)
		}
		t.mu.Lock()
		if t.gui == s {
			t.gui, t.guiStop = nil, nil
		}
		t.mu.Unlock()
		cancel()
	}()
	return s, cancel, nil
}

func (t *trayApp) desktopEvents() []gui.DesktopEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []gui.DesktopEvent
	for _, e := range tray.Events {
		out = append(out, gui.DesktopEvent{Key: e.Key, Label: e.Label, On: t.prefs.On(e.Key)})
	}
	return out
}

func (t *trayApp) setDesktop(on map[string]bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := tray.Prefs{Notify: on, NMDisconnect: t.prefs.NMDisconnect}
	if err := tray.SavePrefs(t.prefsPath, p); err != nil {
		return err
	}
	t.prefs = p
	return nil
}

// openLink opens the link through a file of mode 0600 (F41): in a browser in the app mode when one is installed
// (-browser auto or app), else in the default browser.
func (t *trayApp) openLink(link string) error {
	if t.browser != "default" {
		for _, b := range appBrowsers {
			path, err := exec.LookPath(b)
			if err != nil {
				continue
			}
			file, err := linkFile(link)
			if err != nil {
				return err
			}
			time.AfterFunc(70*time.Second, func() { _ = os.RemoveAll(filepath.Dir(file)) })
			cmd := exec.Command(path, "--app=file://"+file)
			cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
			if err := cmd.Start(); err != nil {
				return err
			}
			go func() { _ = cmd.Wait() }()
			return nil
		}
		if t.browser == "app" {
			return errors.New("no browser with an app mode (chromium, google-chrome, brave, microsoft-edge)")
		}
	}
	return openBrowser(link)
}

// autostartPath is the file of the autostart entry: the desktop entry of XDG autostart, on macOS a LaunchAgent of the
// user (plan 51).
func autostartPath() (string, error) {
	if goruntime.GOOS == "windows" { // plan 52 §4: the Run key of the user
		return winAutostartPath(), nil
	}
	if goruntime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "LaunchAgents", trayUserAgentLabel+".plist"), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "autostart", "magrathea-tray.desktop"), nil
}

// autostartHint tells how a user stops the tray of all users (the entry of the installation or of the package) for the
// own session; -remove-autostart removes only the entry of the user. Empty: no entry for all users.
func autostartHint(goos string, uid int, exists func(string) bool) string {
	if goos == "darwin" {
		if !exists(trayAgentSystemPlist) {
			return ""
		}
		return fmt.Sprintf("The installation starts the tray for all users (%s); to stop it for your user from the "+
			"next login: launchctl disable gui/%d/%s (launchctl enable reverses it)", trayAgentSystemPlist, uid,
			trayAgentLabel)
	}
	const all = "/etc/xdg/autostart/magrathea-tray.desktop"
	if !exists(all) {
		return ""
	}
	return "The package starts the tray for all users (" + all + "); to stop it for your user: a file " +
		"~/.config/autostart/magrathea-tray.desktop with the two lines [Desktop Entry] and Hidden=true"
}

// systemFileExists says whether a file of the system exists (the LaunchAgent of all users). A test replaces it: the
// test must not depend on an installation of Magrathea on the host.
var systemFileExists = func(p string) bool { _, err := os.Stat(p); return err == nil }

// launchctlRun runs launchctl in the session of the user (macOS).
func launchctlRun(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// darwinOldUserAgent removes the LaunchAgent of the user with the label of all users (an older -install-autostart;
// S-309); removed is true when there was one.
func darwinOldUserAgent(path string) bool {
	return os.Remove(filepath.Join(filepath.Dir(path), trayAgentLabel+".plist")) == nil
}

// removeAutostart removes the autostart entry; removed is false when there was none. On macOS the tray of all users
// starts again for the user.
func removeAutostart() (path string, removed bool, err error) {
	if path, err = autostartPath(); err != nil {
		return "", false, err
	}
	if goruntime.GOOS == "windows" {
		removed, err := winAutostartRemove()
		return path, removed, err
	}
	if goruntime.GOOS == "darwin" {
		old := darwinOldUserAgent(path)
		if err := overrideSystemTray(launchctlRun, os.Getuid(), systemFileExists, false); err != nil {
			return path, false, fmt.Errorf("launchctl enable: %w", err)
		}
		if old {
			removed = true
		}
	}
	switch err := os.Remove(path); {
	case errors.Is(err, os.ErrNotExist) && removed:
		return path, true, nil
	case errors.Is(err, os.ErrNotExist):
		return path, false, nil
	case err != nil:
		return path, false, err
	}
	return path, true, nil
}

// installAutostart writes the autostart entry of the desktop session (XDG autostart) with the flags args.
func installAutostart(args []string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	path, err := autostartPath()
	if err != nil {
		return "", err
	}
	if goruntime.GOOS == "windows" {
		return path, winAutostartInstall(winCommandLine(trayCommandPath(exe), append([]string{"tray"}, args...)))
	}
	if goruntime.GOOS == "darwin" { // plan 51: a LaunchAgent of the user
		program := trayCommandPath(exe)
		if _, err := os.Stat(filepath.Join(darwinBinDir, "magrathea")); err == nil {
			program = filepath.Join(darwinBinDir, "magrathea") // the copy of sudo magrathea install: it stays after an update
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, trayAgentPlist(trayUserAgentLabel, program, args), 0o644); err != nil {
			return path, err
		}
		darwinOldUserAgent(path)
		// The entry of the user replaces the tray of all users in the session of the user.
		if err := overrideSystemTray(launchctlRun, os.Getuid(), systemFileExists, true); err != nil {
			return path, fmt.Errorf("launchctl disable: %w", err)
		}
		return path, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, []byte(autostartEntry(trayCommandPath(exe), args)), 0o644)
}

// trayCommandPath is the program of the autostart entry: magrathea of the PATH when it is the same program (a Nix
// profile: the executable is a store path of one version, and the session would start the old tray after an update).
func trayCommandPath(exe string) string {
	if p, err := exec.LookPath("magrathea"); err == nil {
		a, errA := os.Stat(p)
		b, errB := os.Stat(exe)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			return p
		}
	}
	return exe
}

// autostartEntry is the text of the desktop entry (S-40, SR-2026-12-02: the program and the arguments with the quotes
// of the Desktop Entry Specification, for a path with a space).
func autostartEntry(program string, args []string) string {
	cmd := []string{desktopQuote(program), "tray"}
	for _, a := range args {
		cmd = append(cmd, desktopQuote(a))
	}
	return "[Desktop Entry]\nType=Application\nName=Magrathea\nComment=The tray of Magrathea\nExec=" +
		strings.Join(cmd, " ") + "\nIcon=io.github.scm2342.magrathea\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n"
}

// desktopQuote quotes an argument of Exec= (the Desktop Entry Specification): in double quotes when it has a reserved
// character, with a backslash before ", `, $ and \; % is %% (a field code otherwise); then the escape of a string
// value doubles each backslash.
func desktopQuote(a string) string {
	a = strings.ReplaceAll(a, "%", "%%")
	if a != "" && !strings.ContainsAny(a, " \t\n\"'\\><~|&;$*?#()`=") {
		return a
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range a {
		if strings.ContainsRune("\"`$\\", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return strings.ReplaceAll(b.String(), "\\", "\\\\")
}

// notJoined is the status of an agent in the mode "not joined" (plan 40 step e); a Watch waits (no busy loop).
func (t *trayApp) notJoined(ctx context.Context, wait time.Duration) (*localv1.GetStatusResponse, bool) {
	if !notJoined(admin.DialOnboard(t.socket)) {
		return nil, false
	}
	t.waitNotJoined(ctx, wait)
	return &localv1.GetStatusResponse{NotJoined: true}, true
}

// waitNotJoined waits before the next question of the status loop to an agent that did not join: at most 10 s, and
// not after a join from the tray (TRAY-12: wake).
func (t *trayApp) waitNotJoined(ctx context.Context, wait time.Duration) {
	if wait <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-t.wakeCh():
	case <-time.After(min(wait, 10*time.Second)):
	}
}

// menuMode is what a disconnect in the network menu does (ADR-0084): switch or ignore.
func (t *trayApp) menuMode() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.prefs.NMDisconnect
}

// setMenuMode saves the choice; the profile sync of the tray writes it into the profile of NetworkManager.
func (t *trayApp) setMenuMode(mode string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := tray.Prefs{Notify: t.prefs.Notify, NMDisconnect: mode}
	if err := tray.SavePrefs(t.prefsPath, p); err != nil {
		return err
	}
	t.prefs.NMDisconnect = mode
	return nil
}

// desktop is the page Desktop of the tray: the notifications, and on Linux the choice of the network menu.
func (t *trayApp) desktop() *gui.Desktop {
	d := &gui.Desktop{Get: t.desktopEvents, Set: t.setDesktop}
	if goruntime.GOOS == "linux" { // the profile of NetworkManager (ADR-0072, ADR-0084)
		d.Menu, d.SetMenu = t.menuMode, t.setMenuMode
	}
	return d
}

// winCommandLine is the command line of the program with the arguments for the Run key of Windows (plan 52 step i),
// each one quoted as syscall.EscapeArg does (the rules of CommandLineToArgvW and of the C runtime).
func winCommandLine(program string, args []string) string {
	out := []string{winQuote(program)}
	for _, a := range args {
		out = append(out, winQuote(a))
	}
	return strings.Join(out, " ")
}

// winQuote quotes one argument: in double quotes when it has a space or a tab; a backslash before each " and
// before the backslashes in front of it; the backslashes at the end doubled before the closing quote.
func winQuote(s string) string {
	if s == "" {
		return `""`
	}
	space := strings.ContainsAny(s, " \t")
	if !space && !strings.ContainsAny(s, `"`) {
		return s
	}
	var b strings.Builder
	if space {
		b.WriteByte('"')
	}
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			slashes++
			b.WriteByte(c)
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			b.WriteByte(c)
			slashes = 0
		default:
			slashes = 0
			b.WriteByte(c)
		}
	}
	if space {
		b.WriteString(strings.Repeat(`\`, slashes))
		b.WriteByte('"')
	}
	return b.String()
}

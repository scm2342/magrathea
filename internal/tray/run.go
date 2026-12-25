package tray

// The loop of the tray (plan 37 §3.1): the status of the device as a long-poll of the agent socket (WatchStatus;
// polling only for an older agent), the admin data each minute with a session, the view and the notifications, and
// the actions of the menu.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/hint"
)

// ErrNoWatch is the answer of an agent without WatchStatus (older than release 0.29): the loop polls.
var ErrNoWatch = errors.New("tray: the agent has no WatchStatus")

// Backend is the device and the network for the tray.
type Backend interface {
	// Watch is WatchStatus of the agent socket; ErrNoWatch for an older agent.
	Watch(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error)
	Status(ctx context.Context) (*localv1.GetStatusResponse, error)
	// Admin gives the admin data with a session (admin false: none), the end of the session and the network name.
	Admin(ctx context.Context) (admin bool, waiting, pending int, sessionMs int64, network string)
	SetExit(ctx context.Context, selection string) error
	CloseAll(ctx context.Context) ([]string, error)
	SetConnected(ctx context.Context, connected bool) error                    // release 0.33 (ADR-0066)
	EndDebug(ctx context.Context) error                                        // release 0.40 (plan 47 §6.1): "End now"
	StopAllServices(ctx context.Context) (stopped, failed []string, err error) // plan 61 §8: "Stop all services"
}

// UI is the display: the icon and the menu, and the notifications.
type UI interface {
	Show(v View, admin bool) error
	Notify(n Notification) error
}

// Options are the options of Run.
type Options struct {
	Prefs     func() Prefs            // the preferences now (the page "Desktop" can change them)
	Open      func(page string) error // open a page of the web GUI
	Log       *slog.Logger
	Now       func() time.Time
	Poll      time.Duration // the interval of the polling of an older agent; default 5 s
	AdminPoll time.Duration // the interval of the admin data; default 60 s
	// AdminNow runs the admin poll at once (a login in the GUI of the tray, TRAY-07); nil: only the interval.
	AdminNow <-chan struct{}
	// FirstShowWait is the longest wait for the first answer of the agent before the first icon (default 10 s): a tray
	// host reads the menu when the icon registers, and some hosts keep that first menu.
	FirstShowWait time.Duration
	// OnStatus gets each status of the agent (nil: no answer), for the profile of NetworkManager (TRAY-06).
	OnStatus func(*localv1.GetStatusResponse)
	// User gives the user of the tray as the agent sees it (nil or "": not known): "Disconnected (by you)" only for
	// this user (TRAY-04).
	User func() string
}

// Run runs the tray until ctx ends or the user quits. actions are the actions of the menu, of the icon and of the
// notifications.
func Run(ctx context.Context, b Backend, ui UI, actions <-chan Action, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Poll == 0 {
		o.Poll = 5 * time.Second
	}
	if o.AdminPoll == 0 {
		o.AdminPoll = time.Minute
	}
	if o.FirstShowWait == 0 {
		o.FirstShowWait = 10 * time.Second
	}
	start := o.Now()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var snap Snapshot
	answered := false // the agent answered the status once (an answer or an error)
	changed := make(chan struct{}, 1)
	kick := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	go func() { // the status of the device
		known, lastErr := "", ""
		for ctx.Err() == nil {
			st, h, err := b.Watch(ctx, known, 60*time.Second)
			poll := errors.Is(err, ErrNoWatch)
			if poll { // an older agent
				st, err = b.Status(ctx)
				h = ""
			}
			// U05: the error goes to the log once for each change (the texts have a fixed sentence).
			if err != nil && err.Error() != lastErr && connect.CodeOf(err) != connect.CodePermissionDenied && ctx.Err() == nil {
				logWarn(o.Log, "tray: the agent does not answer", err)
			}
			lastErr = ""
			if err != nil {
				lastErr = err.Error()
			}
			mu.Lock()
			if o.User != nil {
				snap.User = o.User()
			}
			if err != nil {
				snap.Status, snap.StatusErr = nil, err.Error()
			} else {
				snap.Status, snap.StatusErr = st, ""
			}
			// polkit refuses through the API; the pipe of Windows (and a socket without access) refuses the connect.
			snap.Refused = connect.CodeOf(err) == connect.CodePermissionDenied || errors.Is(err, fs.ErrPermission)
			answered = true
			mu.Unlock()
			kick()
			if o.OnStatus != nil {
				o.OnStatus(st)
			}
			if err != nil || poll { // polling, or the agent does not answer: again after the interval
				known = ""
				select {
				case <-ctx.Done():
					return
				case <-time.After(o.Poll):
				}
				continue
			}
			known = h
		}
	}()
	go func() { // the admin data
		for {
			admin, waiting, pending, sessionMs, network := b.Admin(ctx)
			mu.Lock()
			sessionMs = keepSessionEnd(snap.SessionMs, sessionMs, o.Now()) // TRAY-08
			snap.Admin, snap.Waiting, snap.Pending, snap.SessionMs, snap.Network = admin, waiting, pending, sessionMs, network
			mu.Unlock()
			kick()
			select {
			case <-ctx.Done():
				return
			case <-time.After(o.AdminPoll):
			case <-o.AdminNow:
			}
		}
	}()
	// TRAY-01: the notifications go out in their order, but not on the loop (osascript on macOS can take 10 s).
	notes := make(chan Notification, 64)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case n := <-notes:
				if err := ui.Notify(n); err != nil && o.Log != nil {
					o.Log.Warn("tray: a notification", "error", err)
				}
			}
		}
	}()
	notify := func(n Notification) {
		select {
		case notes <- n:
		case <-ctx.Done():
		}
	}
	noAgent := func() bool { // TRAY-02: the agent does not answer
		mu.Lock()
		defer mu.Unlock()
		return answered && snap.Status == nil && !snap.Refused
	}
	// TRAY-01 (the target R2): each action runs outside the loop with a deadline; its item shows the busy text and is
	// disabled until the result comes.
	type result struct {
		key   string
		notes []Notification
	}
	results := make(chan result)
	busy := map[string]string{} // the busy key → the kind of the running action
	var t Tracker
	refresh := time.NewTicker(time.Minute) // the time rules (the grace of the connection, the confirmation)
	defer refresh.Stop()
	// The first icon waits for the first answer of the agent, at most FirstShowWait (the owner, 2026-12-09: a tray that
	// started with a restart of the agent showed no exit nodes until its own restart).
	firstShow := time.NewTimer(o.FirstShowWait)
	defer firstShow.Stop()
	shown := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-refresh.C:
		case <-firstShow.C:
		case r := <-results:
			delete(busy, r.key)
			for _, n := range r.notes {
				notify(n)
			}
		case a := <-actions:
			if a.Kind == "quit" {
				return nil
			}
			key := busyKey(a.Kind)
			if _, running := busy[key]; running {
				continue // a second click while the action runs (its item is disabled)
			}
			busy[key] = a.Kind
			go func() {
				actx, cancel := context.WithTimeout(ctx, actionTimeout(key))
				defer cancel()
				ns := runAction(actx, b, o, a, noAgent)
				select {
				case results <- result{key, ns}:
				case <-ctx.Done():
				}
			}()
		}
		mu.Lock()
		s, ready := snap, answered
		mu.Unlock()
		if !shown && !ready && o.Now().Before(start.Add(o.FirstShowWait)) {
			continue
		}
		shown = true
		v, ns := t.Step(s, o.Prefs(), o.Now())
		if len(busy) > 0 {
			v.Busy = maps.Clone(busy)
		}
		if err := ui.Show(v, s.Admin); err != nil && o.Log != nil {
			o.Log.Warn("tray: the icon", "error", err)
		}
		for _, n := range ns {
			notify(n)
		}
	}
}

// actionTimeouts are the deadlines of the actions by their busy key (TRAY-01): the switch waits for the polkit dialog
// (60 s in the agent); "open" for the web GUI and the browser (the dial and the identity: 30 s).
var actionTimeouts = map[string]time.Duration{
	"switch": 70 * time.Second, "open": 40 * time.Second, "exit": 20 * time.Second, "end-debug": 20 * time.Second,
	"stop-services": 20 * time.Second, "reconnect": 10 * time.Second,
}

func actionTimeout(key string) time.Duration {
	if d, ok := actionTimeouts[key]; ok {
		return d
	}
	return 10 * time.Second
}

// busyKey is the group of an action: connect and disconnect are one switch.
func busyKey(kind string) string {
	if kind == "connect" || kind == "disconnect" {
		return "switch"
	}
	return kind
}

// runAction runs one action of the menu and gives its notifications. S-38 (SR-2026-12-02): a notification has a fixed
// text; the error of the agent can name peers (the lock screen), so it goes to the log, and the page "This device"
// shows the state.
func runAction(ctx context.Context, b Backend, o Options, a Action, noAgent func() bool) []Notification {
	switch a.Kind {
	case "open":
		// U06: a click that opens nothing gives a notification; the error goes to the log (S-38). Open has no context:
		// after the deadline the tray says that the window did not open (a later window still opens).
		done := make(chan error, 1)
		go func() { done <- o.Open(a.Arg) }()
		var err error
		select {
		case err = <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err == nil {
			return nil
		}
		logWarn(o.Log, "tray: open the web GUI", err)
		body := "Run magrathea gui in a terminal for the details."
		if noAgent() { // TRAY-02: the real next step
			body = "The Magrathea agent does not answer. Start it (" + hint.StartAgent + ")."
		}
		return []Notification{{Key: "open-action", Title: "Magrathea: the window did not open", Body: body, Urgency: 1}}
	case "exit":
		if err := b.SetExit(ctx, a.Arg); err != nil {
			logWarn(o.Log, "tray: the exit node", err)
			// The key of an action result is not the key of a condition: the end of the condition closes only its own
			// notification (U10).
			return []Notification{{Key: "exit-action", Title: "Magrathea: the exit node",
				Body: "The exit node did not change. Open Magrathea for the details.", Page: "device", Urgency: 1}}
		}
	case "connect", "disconnect":
		if err := b.SetConnected(ctx, a.Kind == "connect"); err != nil {
			logWarn(o.Log, "tray: "+a.Kind, err)
			return []Notification{{Key: "switch", Title: "Magrathea: " + a.Kind, Body: "The device did not " +
				a.Kind + ". Open Magrathea for the details.", Page: "device", Urgency: 1}}
		}
	case "end-debug":
		text := "The debug session ended. No admin can start a new one for the pause of the debug grant."
		if err := b.EndDebug(ctx); err != nil {
			logWarn(o.Log, "tray: end the debug session", err)
			text = "The debug session did not end. Open Magrathea for the details."
			// S-210: the end is local first; only the report to the server nodes failed.
			if strings.Contains(err.Error(), "is off on this device") {
				text = "The debug session ended on this device; the server nodes did not get the report yet."
			}
		}
		return []Notification{{Key: "debug-action", Title: "Magrathea: debug session", Body: text, Page: "device",
			Urgency: 1}}
	case "stop-services":
		stopped, failed, err := b.StopAllServices(ctx)
		text := fmt.Sprintf("%s stopped.", plural(len(stopped), "service", "services"))
		if err != nil || len(failed) > 0 {
			logWarn(o.Log, "tray: stop all services", err)
			text = "Some services did not stop. Open Magrathea for the details."
		}
		return []Notification{{Key: "stop-services", Title: "Magrathea: services", Body: text, Page: "device",
			Urgency: 1}}
	case "reconnect":
		closed, err := b.CloseAll(ctx)
		text := "The tunnels are built again at the next packet."
		if err != nil {
			logWarn(o.Log, "tray: reconnect", err)
			text = "Some tunnels were not closed. Open Magrathea for the details."
		} else if len(closed) == 0 {
			text = "No tunnel to close (the tunnels to the server nodes stay)."
		}
		return []Notification{{Key: "reconnect", Title: "Magrathea: reconnect", Body: text, Page: "device", Urgency: 1}}
	}
	return nil
}

func logWarn(l *slog.Logger, msg string, err error) {
	if l != nil {
		l.Warn(msg, "error", err)
	}
}

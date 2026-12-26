package tray

// The profile of NetworkManager (release 0.36, ADR-0072): the tray adds it for its user, removes it, and keeps it
// equal to the state of the agent (the agent is the source of the state). The tray runs in the session of the user,
// so the defaults of NetworkManager permit it without a password.

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/nmplugin"
)

// NMProfile is a profile of NetworkManager for the plugin of Magrathea.
type NMProfile struct {
	Path    string // the D-Bus path of the connection
	UUID    string
	Network string // vpn.data network
	// Disconnect is vpn.data disconnect (ADR-0084): switch (also empty) or ignore.
	Disconnect string
}

// NM is the part of NetworkManager that the tray uses.
type NM interface {
	// Available reports whether NetworkManager runs and the plugin of Magrathea is installed.
	Available(ctx context.Context) bool
	// Profile finds the profile of the plugin with the permissions of this user.
	Profile(ctx context.Context) (NMProfile, bool, error)
	Add(ctx context.Context, network string) (NMProfile, error)
	Remove(ctx context.Context, p NMProfile) error
	// Active reports whether the profile has an active connection (each state: activating, activated, deactivating).
	Active(ctx context.Context, p NMProfile) (bool, error)
	Activate(ctx context.Context, p NMProfile) error
	// SetDisconnect sets vpn.data disconnect of the profile (ADR-0084).
	SetDisconnect(ctx context.Context, p NMProfile, mode string) error
	// VPNEvents gives the state changes of the VPN connections of the profile (TRAY-14) until ctx ends; nil: none.
	VPNEvents(ctx context.Context) <-chan VPNEvent
}

// VPNEvent is a state change of a VPN connection of the profile.
type VPNEvent struct {
	Failed bool // the connect failed (the plugin refused, or the tunnel was not up in time)
}

// nmLogHint is the place of the reason of a failed connect: the log of the plugin (its lines have component=nm-plugin).
const nmLogHint = "sudo journalctl -b -g component=nm-plugin"

// activateGrace: a failure in this time after an activation by the tray is the failure of that activation (the log
// has it): no notification. It is longer than the wait of the plugin for the tunnel (nmplugin UpTimeout).
const activateGrace = 90 * time.Second

// Event handles a state change of a VPN connection of the profile (TRAY-14): a failed connect in the network menu
// gives a notification with the reason that the status st has, else the place of the details. The text has no names
// (the lock screen).
func (s *ProfileSync) Event(ev VPNEvent, st *localv1.GetStatusResponse) {
	if !ev.Failed || s.Notify == nil {
		return
	}
	now := s.now()
	if !s.lastActivate.IsZero() && now.Sub(s.lastActivate) < activateGrace {
		return
	}
	body := "Open Magrathea for the details; the log of the system has the reason (" + nmLogHint + ")."
	// The reason first (for example refused certificates), then the state of the connection itself.
	if nmplugin.AccessEnded(st, now) { // plan 68 §5 (USE-12): only a login connects again
		a := accessOf(Snapshot{Status: st}, now)
		s.Notify(Notification{Key: "nm-failed", Title: "Magrathea: network access", Body: a.Text, Page: "login",
			Urgency: 2})
		return
	}
	reason := ""
	for _, c := range conditions(Snapshot{Status: st}, now) {
		if c.Attention && (reason == "" || c.Key != "connection") {
			reason = c.Text
			if c.Key != "connection" {
				break
			}
		}
	}
	if reason != "" {
		body = reason + ". Open Magrathea for the details."
	}
	s.Notify(Notification{Key: "nm-failed", Title: "Magrathea: the network menu did not connect", Body: body,
		Page: "device", Urgency: 1})
}

// The profile state file: the UUID of the profile that the tray added, or "off" when the user deleted it.
const nmOff = "off"

// ProfileSync keeps the profile equal to the state of the agent.
type ProfileSync struct {
	NM NM
	// State is the file of the profile state (NMStatePath).
	State string
	// Status gets a fresh status of the agent before an activation (the only call of the agent by the sync).
	Status func(ctx context.Context) (*localv1.GetStatusResponse, error)
	// Notify tells the user (the reason of a refused disconnect).
	Notify func(Notification)
	Log    *slog.Logger
	Now    func() time.Time
	// Disconnect is the preference of the user for a disconnect in the network menu (ADR-0084): switch (also empty)
	// or ignore. nil: switch.
	Disconnect func() string

	// Settle is the time that the profile must be inactive while the tunnel is up before the tray activates it: a
	// disconnect in the menu reaches the agent after NetworkManager deactivates the profile.
	Settle time.Duration
	// Pause is the shortest time between two activations.
	Pause time.Duration

	inactiveSince time.Time
	lastActivate  time.Time
	wasActive     bool
	activateErr   string // the last error of an activation: the log has each new error once
}

// NMStatePath is the file of the profile state, next to the preferences of the tray.
func NMStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "magrathea", "nm-profile"), nil
}

func (s *ProfileSync) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *ProfileSync) readState() string {
	b, err := os.ReadFile(s.State)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *ProfileSync) writeState(v string) {
	if v == "" {
		if err := os.Remove(s.State); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.Log.Warn("the profile state of NetworkManager", "error", err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.State), 0o700); err == nil {
		err = os.WriteFile(s.State, []byte(v+"\n"), 0o600)
		if err == nil {
			return
		}
	}
	s.Log.Warn("the profile state of NetworkManager", "file", s.State)
}

// Step compares the status of the agent with the profile and acts once. st nil: the agent did not answer.
func (s *ProfileSync) Step(ctx context.Context, st *localv1.GetStatusResponse) {
	if st == nil || !s.NM.Available(ctx) {
		return
	}
	p, ok, err := s.NM.Profile(ctx)
	if err != nil {
		s.Log.Info("the profiles of NetworkManager", "error", err)
		return
	}
	state := s.readState()
	// Not joined (also after "Forget network"), or this user may not switch: no profile.
	if st.GetNotJoined() || !st.GetSwitchRight() || st.GetNetworkName() == "" {
		if ok {
			if err := s.NM.Remove(ctx, p); err != nil {
				s.Log.Warn("remove the profile of NetworkManager", "error", err)
				return
			}
			s.Log.Info("removed the profile of NetworkManager")
		}
		if state != nmOff || st.GetNotJoined() {
			s.writeState("") // a new join adds the profile again
		}
		return
	}
	if state == nmOff {
		return // the user deleted the profile: turned off
	}
	if !ok {
		if state != "" {
			s.Log.Info("the user deleted the profile of NetworkManager: the tray does not add it again")
			s.writeState(nmOff)
			return
		}
		p, err = s.NM.Add(ctx, st.GetNetworkName())
		if err != nil {
			s.Log.Warn("add the profile of NetworkManager", "error", err)
			return
		}
		s.writeState(p.UUID)
		s.Log.Info("added the profile of NetworkManager", "network", p.Network)
	} else if p.Network != st.GetNetworkName() {
		// Another network: a new profile (its name in the menu).
		if err := s.NM.Remove(ctx, p); err != nil {
			s.Log.Warn("remove the profile of NetworkManager", "error", err)
			return
		}
		s.writeState("")
		return
	}
	// ADR-0084: the preference of the user for a disconnect in the menu, in vpn.data of the profile.
	if want := s.disconnectMode(); want != normalMode(p.Disconnect) {
		if err := s.NM.SetDisconnect(ctx, p, want); err != nil {
			s.Log.Warn("set vpn.data disconnect of the profile of NetworkManager", "error", err)
		} else {
			s.Log.Info("the profile of NetworkManager: a disconnect in the menu", "disconnect", want)
		}
	}
	active, err := s.NM.Active(ctx, p)
	if err != nil {
		s.Log.Info("the active connections of NetworkManager", "error", err)
		return
	}
	now := s.now()
	// Plan 68 §5 (USE-12): after the end of the network access the plugin reports a failed login; the tray activates
	// the profile again after a login on the device.
	if active || !nmplugin.Up(st) || nmplugin.AccessEnded(st, now) {
		s.inactiveSince = time.Time{}
		s.wasActive = active
		return
	}
	// The tunnel is up and the profile is not active: a connect by the CLI or the tray, a refused disconnect in the
	// menu, or a crash of the plugin.
	if s.inactiveSince.IsZero() {
		s.inactiveSince = now
		return
	}
	if now.Sub(s.inactiveSince) < s.Settle || now.Sub(s.lastActivate) < s.Pause {
		return
	}
	fresh, err := s.Status(ctx)
	if err != nil || !nmplugin.Up(fresh) || nmplugin.AccessEnded(fresh, now) {
		return
	}
	s.lastActivate = now
	if err := s.NM.Activate(ctx, p); err != nil {
		if err.Error() != s.activateErr {
			s.Log.Warn("activate the profile of NetworkManager (the tray tries again; the log has the next error only "+
				"when it changes)", "error", err)
			s.activateErr = err.Error()
		}
		return
	}
	s.activateErr = ""
	if s.wasActive && !fresh.GetDisconnectPermitted() && fresh.GetDisconnectedMs() == 0 {
		// A disconnect in the menu that the agent refused (the setting connection.user_disconnect).
		s.Notify(Notification{Key: "nm-refused", Title: "Magrathea stays connected",
			Body: "The admin of the network does not permit a disconnect of this device.", Page: "device"})
	}
	s.wasActive = false
	s.inactiveSince = time.Time{}
}

// StatusFeed gives the newest status of the loop of the tray to the profile sync (TRAY-06). A send never blocks: a
// status that the sync did not read yet is replaced by the newer one. nil: the agent did not answer.
type StatusFeed struct {
	c chan *localv1.GetStatusResponse
}

// NewStatusFeed makes a feed.
func NewStatusFeed() *StatusFeed { return &StatusFeed{c: make(chan *localv1.GetStatusResponse, 1)} }

// Send gives a new status (one sender: the status loop of the tray).
func (f *StatusFeed) Send(st *localv1.GetStatusResponse) {
	for {
		select {
		case f.c <- st:
			return
		default:
		}
		select {
		case <-f.c: // an older status that nobody read
		default:
		}
	}
}

// C is the channel of the statuses.
func (f *StatusFeed) C() <-chan *localv1.GetStatusResponse { return f.c }

// RunProfileSync calls Step for each new status of the loop of the tray (TRAY-06: no poll of the agent), and after
// idle with the last status (a change in NetworkManager alone, for example a deleted profile), and for each state
// change of the VPN connection of the profile. While an activation
// waits for the settle time, it calls Step again after that time.
func RunProfileSync(ctx context.Context, s *ProfileSync, statuses <-chan *localv1.GetStatusResponse, idle time.Duration) {
	events := s.NM.VPNEvents(ctx)
	var st *localv1.GetStatusResponse
	select { // the first status
	case <-ctx.Done():
		return
	case st = <-statuses:
	}
	for {
		s.Step(ctx, st)
		wait := idle
		if !s.inactiveSince.IsZero() {
			next := s.inactiveSince.Add(s.Settle)
			if p := s.lastActivate.Add(s.Pause); p.After(next) {
				next = p
			}
			wait = min(idle, max(next.Sub(s.now()), 10*time.Millisecond))
		}
		select {
		case <-ctx.Done():
			return
		case st = <-statuses:
		case ev, ok := <-events: // a change in the network menu: at once (for example a refused disconnect)
			if !ok {
				events = nil
				continue
			}
			s.Event(ev, st)
		case <-time.After(wait):
		}
	}
}

// normalMode is switch or ignore (an empty or unknown value: switch, the default of the plugin).
func normalMode(m string) string {
	if m == nmplugin.DisconnectIgnore {
		return m
	}
	return nmplugin.DisconnectSwitch
}

func (s *ProfileSync) disconnectMode() string {
	if s.Disconnect == nil {
		return nmplugin.DisconnectSwitch
	}
	return normalMode(s.Disconnect())
}

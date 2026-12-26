// Package nmplugin is the NetworkManager VPN plugin (release 0.36, plan 42 §3, ADR-0072): `magrathea nm-plugin`.
// The plugin is only a client of the agent socket: Connect and Disconnect are the switch of ADR-0066. It reports no
// TUN, no IP configuration and the gateway 127.0.0.1, so NetworkManager does not touch the interface, the routes or
// the DNS of Nebula (the spike nm-plugin). It reports "started" when the tunnel of the agent is up and "stopped" when
// the agent reports it down.
package nmplugin

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devclient"
)

// The states of NMVpnServiceState.
const (
	StateInit     uint32 = 1
	StateShutdown uint32 = 2
	StateStarting uint32 = 3
	StateStarted  uint32 = 4
	StateStopping uint32 = 5
	StateStopped  uint32 = 6
)

// The reasons of NMVpnPluginFailure.
const (
	FailureLoginFailed   uint32 = 0
	FailureConnectFailed uint32 = 1
)

// Gateway is the external gateway that the plugin reports: NetworkManager needs one, and its host route to
// 127.0.0.1 has no effect (the table local comes first).
var Gateway = [4]byte{127, 0, 0, 1}

// Agent is the part of the agent socket that the plugin uses (devclient.Socket).
type Agent interface {
	// SetConnectedFor switches for the user of the profile (S-132): the agent applies the rule of the joiner to it.
	SetConnectedFor(ctx context.Context, connected bool, user string) error
	WatchStatus(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error)
}

// Signals are the signals of the plugin to NetworkManager.
type Signals interface {
	StateChanged(state uint32)
	Config(config map[string]dbus.Variant)
	Failure(reason uint32)
}

// Up reports whether the tunnel of the agent is up: joined, Nebula runs, and no disconnect by a user.
func Up(st *localv1.GetStatusResponse) bool {
	return st != nil && !st.GetNotJoined() && st.GetNebulaRunning() && st.GetDisconnectedMs() == 0
}

// AccessEnded reports whether the network access of this user device ended by its confirmation limit or at a
// disconnect (plan 68 §4.5): Nebula can run with the bootstrap certificate, but only a login on the device connects it
// again (USE-12). The idle limit is not part of it (the refusal of the renewal, as before).
func AccessEnded(st *localv1.GetStatusResponse, now time.Time) bool {
	if st.GetRefusedReason() == "idle" || st.GetRefusedReason() == "" && st.GetRenewalRefused() != "" {
		return false
	}
	return st.GetUserDevice() && devclient.AccessOf(st, now, "").State == devclient.AccessEnded
}

// Config is the configuration of the plugin: no TUN, no IP configuration, the gateway 127.0.0.1.
func Config() map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"gateway": dbus.MakeVariant(binary.NativeEndian.Uint32(Gateway[:])), // network byte order in memory
		"has-ip4": dbus.MakeVariant(false),
		"has-ip6": dbus.MakeVariant(false),
	}
}

// Plugin is the state of the plugin for one connection.
type Plugin struct {
	dial func(ctx context.Context) (Agent, error)
	sig  Signals
	log  *slog.Logger

	// SwitchTimeout is the time for SetConnected, UpTimeout the time until the tunnel is up after it.
	SwitchTimeout, UpTimeout time.Duration
	// Retry is the time between two calls of WatchStatus after an error (for example a restart of the agent).
	Retry time.Duration
	// Why is the reason why NetworkManager deactivates the profile with the UUID itself (ADR-0084: the sleep, the
	// loss of the device of the base connection); "": a person, or not known. nil: always "".
	Why func(ctx context.Context, uuid string) string
	// Mode is the current vpn.data disconnect of the connection with the UUID ("": not known; the value of Connect
	// applies). The tray can change it while the connection runs (ADR-0084).
	Mode func(ctx context.Context, uuid string) string

	mu     sync.Mutex
	state  uint32
	user   string             // the user of the profile (S-132)
	uuid   string             // connection.uuid of the profile (ADR-0084)
	ignore bool               // vpn.data disconnect=ignore: Disconnect never switches the agent (ADR-0084)
	cancel context.CancelFunc // the connection or its watch
	done   chan struct{}
	once   sync.Once
}

// New makes a plugin; dial opens the agent socket.
func New(dial func(ctx context.Context) (Agent, error), sig Signals, log *slog.Logger) *Plugin {
	return &Plugin{dial: dial, sig: sig, log: log, state: StateInit, done: make(chan struct{}),
		SwitchTimeout: 90 * time.Second, UpTimeout: 60 * time.Second, Retry: 2 * time.Second}
}

// State is the current state (the property State).
func (p *Plugin) State() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// Done is closed when the plugin stopped: the process ends (NetworkManager starts it again for the next connection).
func (p *Plugin) Done() <-chan struct{} { return p.done }

func (p *Plugin) set(state uint32) {
	p.mu.Lock()
	p.state = state
	p.mu.Unlock()
	p.sig.StateChanged(state)
}

// stop reports "stopped" once and ends the plugin.
func (p *Plugin) stop() {
	p.once.Do(func() {
		p.set(StateStopped)
		close(p.done)
	})
}

// ProfileUser is the one user of connection.permissions of the settings of a profile (S-132, SR-2026-12-05): the
// tray adds the profile with the permissions of its user; a profile without exactly one user (for example an own
// profile of another user without permissions) is refused.
func ProfileUser(settings map[string]map[string]dbus.Variant) (string, error) {
	perms, _ := settings["connection"]["permissions"].Value().([]string)
	var users []string
	for _, p := range perms {
		if rest, ok := strings.CutPrefix(p, "user:"); ok {
			users = append(users, strings.TrimSuffix(rest, ":"))
		}
	}
	if len(users) != 1 || users[0] == "" {
		return "", errors.New("magrathea: the profile needs exactly one user in connection.permissions (the tray adds it)")
	}
	return users[0], nil
}

// The values of vpn.data disconnect (ADR-0084): what a deactivation by a person in NetworkManager does.
const (
	DisconnectSwitch = "switch" // the default: the switch of the user (ADR-0072)
	DisconnectIgnore = "ignore" // NetworkManager does not control the agent: only the profile stops
)

// disconnectMode is vpn.data disconnect of the settings of a profile.
func disconnectMode(settings map[string]map[string]dbus.Variant) (ignore bool, err error) {
	data, _ := settings["vpn"]["data"].Value().(map[string]string)
	switch v := data["disconnect"]; v {
	case "", DisconnectSwitch:
		return false, nil
	case DisconnectIgnore:
		return true, nil
	default:
		return false, fmt.Errorf("magrathea: vpn.data disconnect=%q: the values are %s and %s", v, DisconnectSwitch,
			DisconnectIgnore)
	}
}

// Connect starts the connection for the user of the profile: the switch of the agent, then "started" when the tunnel
// is up. It returns at once; NetworkManager waits for the signals.
func (p *Plugin) Connect(settings map[string]map[string]dbus.Variant) error {
	user, err := ProfileUser(settings)
	if err == nil {
		var ignore bool
		if ignore, err = disconnectMode(settings); err == nil {
			uuid, _ := settings["connection"]["uuid"].Value().(string)
			p.mu.Lock()
			p.uuid, p.ignore = uuid, ignore
			p.mu.Unlock()
		}
	}
	if err != nil {
		p.mu.Lock()
		p.user = "" // S-156: a refused profile leaves no user of an earlier one for Disconnect
		p.mu.Unlock()
		return err
	}
	p.mu.Lock()
	if p.state != StateInit {
		p.mu.Unlock()
		return errors.New("magrathea: the plugin is already connecting or connected")
	}
	p.user = user
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.mu.Unlock()
	p.set(StateStarting)
	go p.run(ctx)
	return nil
}

func (p *Plugin) run(ctx context.Context) {
	fail := func(reason uint32, msg string, err error) {
		p.log.Warn(msg, "error", err)
		p.sig.Failure(reason)
		p.stop()
	}
	a, err := p.dial(ctx)
	if err != nil {
		fail(FailureConnectFailed, "the agent socket", err)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, p.SwitchTimeout)
	err = a.SetConnectedFor(sctx, true, p.profileUser())
	cancel()
	if err != nil {
		// The agent refused (for example not joined) or failed: the reason is in the log of the plugin. The tray sees
		// the failed state in NetworkManager and gives a notification with a fixed text (S-38, TRAY-14).
		fail(FailureConnectFailed, "the agent did not connect", err)
		return
	}
	// Wait until the tunnel is up.
	deadline := time.Now().Add(p.UpTimeout)
	hash := ""
	for {
		st, h, err := a.WatchStatus(ctx, hash, time.Until(deadline))
		if ctx.Err() != nil {
			return
		}
		if err == nil && AccessEnded(st, time.Now()) {
			fail(FailureLoginFailed, "the network access of this device ended: log in on it", nil)
			return
		}
		if err == nil && Up(st) {
			hash = h
			break
		}
		if time.Now().After(deadline) {
			fail(FailureConnectFailed, "the tunnel of the agent is not up", err)
			return
		}
		if err != nil {
			p.sleep(ctx, p.Retry)
		}
		hash = h
	}
	p.sig.Config(Config())
	p.set(StateStarted)
	p.log.Info("connected")
	// Watch the agent: a disconnect by the CLI, the tray or the web GUI ends the connection in NetworkManager.
	for {
		st, h, err := a.WatchStatus(ctx, hash, time.Minute)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			// The agent restarts (Nebula continues, ADR-0009): wait and ask again.
			p.log.Info("the agent socket", "error", err)
			p.sleep(ctx, p.Retry)
			hash = ""
			continue
		}
		hash = h
		if AccessEnded(st, time.Now()) { // plan 68 §5 (USE-12): not connected, the reason for the tray
			fail(FailureLoginFailed, "the network access of this device ended: log in on it", nil)
			return
		}
		if !Up(st) {
			p.log.Info("the tunnel of the agent is down")
			p.stop()
			return
		}
	}
}

func (p *Plugin) profileUser() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.user
}

func (p *Plugin) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Disconnect is the switch "disconnected" of the agent. The plugin stops also when the agent refuses (the setting
// connection.user_disconnect deny): NetworkManager ignores the error, and the tray activates the profile again
// (ADR-0072). The error goes to NetworkManager and to the log.
//
// ADR-0084: the call has no reason. When NetworkManager deactivates the profile itself (the sleep, the loss of the
// device of the base connection; Why), or with vpn.data disconnect=ignore, the plugin only stops: Nebula continues,
// and the tray activates the profile again when the tunnel is up.
func (p *Plugin) Disconnect(ctx context.Context) error {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.mu.Unlock()
	p.set(StateStopping)
	defer p.stop()
	user := p.profileUser()
	if user == "" {
		// S-156 (SR-2026-12-05b): Connect refused the profile (no user, or more than one): the plugin did not switch
		// the agent, and a call without a user is one of root. Nothing to do.
		p.log.Info("disconnected (the profile was refused, the agent was not switched)")
		return nil
	}
	p.mu.Lock()
	uuid, ignore := p.uuid, p.ignore
	p.mu.Unlock()
	if p.Mode != nil {
		switch p.Mode(ctx, uuid) {
		case DisconnectIgnore:
			ignore = true
		case DisconnectSwitch:
			ignore = false
		}
	}
	if ignore {
		p.log.Info("stopped; the agent stays connected (vpn.data disconnect=ignore)")
		return nil
	}
	if p.Why != nil {
		if why := p.Why(ctx, uuid); why != "" {
			p.log.Info("stopped; the agent stays connected: NetworkManager deactivates the profile itself", "reason", why)
			return nil
		}
	}
	a, err := p.dial(ctx)
	if err != nil {
		p.log.Warn("the agent socket", "error", err)
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, p.SwitchTimeout)
	defer cancel()
	if err := a.SetConnectedFor(sctx, false, user); err != nil {
		p.log.Warn("the agent did not disconnect", "error", err)
		return err
	}
	p.log.Info("disconnected")
	return nil
}

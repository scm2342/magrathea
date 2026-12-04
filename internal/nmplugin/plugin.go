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
	"log/slog"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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
	SetConnected(ctx context.Context, connected bool) error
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

	mu     sync.Mutex
	state  uint32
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

// Connect starts the connection: the switch of the agent, then "started" when the tunnel is up. It returns at once;
// NetworkManager waits for the signals.
func (p *Plugin) Connect() error {
	p.mu.Lock()
	if p.state != StateInit {
		p.mu.Unlock()
		return errors.New("magrathea: the plugin is already connecting or connected")
	}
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
	err = a.SetConnected(sctx, true)
	cancel()
	if err != nil {
		// The agent refused (for example not joined) or failed: the reason is in the log of the plugin and in the
		// tray (S-38: not in a notification).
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
		if !Up(st) {
			p.log.Info("the tunnel of the agent is down")
			p.stop()
			return
		}
	}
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
func (p *Plugin) Disconnect(ctx context.Context) error {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.mu.Unlock()
	p.set(StateStopping)
	defer p.stop()
	a, err := p.dial(ctx)
	if err != nil {
		p.log.Warn("the agent socket", "error", err)
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, p.SwitchTimeout)
	defer cancel()
	if err := a.SetConnected(sctx, false); err != nil {
		p.log.Warn("the agent did not disconnect", "error", err)
		return err
	}
	p.log.Info("disconnected")
	return nil
}

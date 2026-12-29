package mobile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"go.yaml.in/yaml/v3"
)

// errNotRunning: Nebula does not run (no TUN yet); the agent tries the reload again.
var errNotRunning = errors.New("mobile: nebula does not run")

// inproc is Nebula in the process of the app (agent.Nebula).
type inproc struct {
	dir     string // the agent directory (current/nebula.yml)
	keys    agent.Keys
	log     *slog.Logger
	conns   *connstat.Recorder // the new tunnels (plan 65 §2); nil in tests without NewCore
	version string
	mu      sync.Mutex
	c       *config.C
	ctrl    *nebula.Control
}

var _ agent.Nebula = (*inproc)(nil)

// configYAML is the Nebula configuration of the current generation for this process: the Nebula key inline (it is
// not in a file), without the control socket, the name of the interface and the mark of the Linux full tunnel
// (the VpnService makes the routes; the app is outside the VPN, spike exit-node).
func (n *inproc) configYAML() (string, error) {
	b, err := os.ReadFile(filepath.Join(n.dir, "current", "nebula.yml"))
	if err != nil {
		return "", err
	}
	cfg := map[string]any{}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return "", err
	}
	key, err := n.keys.NebulaPrivate(agent.SlotCurrent)
	if err != nil {
		return "", err
	}
	delete(cfg, "local_api")
	if tun, ok := cfg["tun"].(map[string]any); ok {
		delete(tun, "dev")
	}
	if l, ok := cfg["listen"].(map[string]any); ok {
		delete(l, "so_mark")
	}
	pki, ok := cfg["pki"].(map[string]any)
	if !ok {
		return "", errors.New("mobile: nebula.yml without pki")
	}
	pki["key"] = string(key)
	out, err := yaml.Marshal(cfg)
	return string(out), err
}

// start runs Nebula with the device of the factory (the TUN of the VpnService).
func (n *inproc) start(factory overlay.DeviceFactory) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctrl != nil {
		return errors.New("mobile: nebula runs already")
	}
	y, err := n.configYAML()
	if err != nil {
		return err
	}
	c := config.NewC(n.log)
	if err := c.LoadString(y); err != nil {
		return fmt.Errorf("mobile: nebula configuration: %w", err)
	}
	ctrl, err := nebula.Main(c, false, n.version, n.log, factory)
	if err != nil {
		return fmt.Errorf("mobile: nebula: %w", err)
	}
	if err := ctrl.Start(); err != nil {
		ctrl.Stop()
		return fmt.Errorf("mobile: nebula start: %w", err)
	}
	n.c, n.ctrl = c, ctrl
	return nil
}

// stop stops Nebula (no error when it does not run).
func (n *inproc) stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctrl != nil {
		n.ctrl.Stop()
		n.c, n.ctrl = nil, nil
	}
	if n.conns != nil {
		n.conns.Reset() // R-16: the VPN off, "Forget network" and the user switch delete the new tunnels
	}
}

func (n *inproc) running() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ctrl != nil
}

// Up reports whether there is a tunnel to the overlay address (gateway.Tunnels).
func (n *inproc) Up(addr netip.Addr) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ctrl != nil && n.ctrl.GetHostInfoByVpnAddr(addr, false) != nil
}

// Connect starts a tunnel to the overlay address (gateway.Tunnels).
func (n *inproc) Connect(addr netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctrl != nil {
		n.ctrl.CreateTunnel(addr)
	}
}

// Reload gives Nebula the configuration of the current generation.
func (n *inproc) Reload() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctrl == nil {
		return errNotRunning
	}
	y, err := n.configYAML()
	if err != nil {
		return err
	}
	if r := n.c.ReloadConfigString(y); r.Err != nil {
		return r.Err
	}
	return nil
}

// CloseTunnel closes the tunnel to the overlay address and tells the peer.
func (n *inproc) CloseTunnel(vpnAddr string) error {
	n.mu.Lock()
	ctrl := n.ctrl
	n.mu.Unlock()
	if ctrl == nil {
		return errNotRunning
	}
	addr, err := netip.ParseAddr(vpnAddr)
	if err != nil {
		return err
	}
	ctrl.CloseTunnel(addr, false)
	return nil
}

// Hostmap returns the tunnels in the form of the control socket (nebulactl).
func (n *inproc) Hostmap() ([]nebulactl.Tunnel, error) {
	n.mu.Lock()
	ctrl := n.ctrl
	n.mu.Unlock()
	if ctrl == nil {
		return nil, errNotRunning
	}
	return hostmapTunnels(ctrl.ListHostmapHosts(false)), nil
}

// hostmapTunnels converts the hosts of the hostmap. Nebula lists a host once for each of its overlay addresses (a
// dual-stack peer comes twice): one tunnel for each local index, as nebulactl does for the control socket.
func hostmapTunnels(hosts []nebula.ControlHostInfo) []nebulactl.Tunnel {
	var out []nebulactl.Tunnel
	seen := map[uint32]bool{}
	for _, h := range hosts {
		if seen[h.LocalIndex] {
			continue
		}
		seen[h.LocalIndex] = true
		t := nebulactl.Tunnel{LocalIndex: h.LocalIndex}
		for _, a := range h.VpnAddrs {
			t.VpnAddrs = append(t.VpnAddrs, a.String())
		}
		if h.CurrentRemote.IsValid() {
			t.CurrentRemote = h.CurrentRemote.String()
		}
		for _, a := range h.CurrentRelaysToMe { // plan 34: direct or through a relay
			t.RelaysToMe = append(t.RelaysToMe, a.String())
		}
		for _, a := range h.CurrentRelaysThroughMe {
			t.RelaysThroughMe = append(t.RelaysThroughMe, a.String())
		}
		if h.Cert != nil {
			t.Cert = &nebulactl.TunnelCert{}
			t.Cert.Details.Name = h.Cert.Name()
			for _, p := range h.Cert.Networks() {
				t.Cert.Details.Networks = append(t.Cert.Details.Networks, p.String())
			}
			t.Cert.Details.Issuer = h.Cert.Issuer()
			t.Cert.Fingerprint, _ = h.Cert.Fingerprint()
		}
		out = append(out, t)
	}
	return out
}

// levelFloor passes only the records at min or higher (the core: debug during a local diagnostic capture).
type levelFloor struct {
	slog.Handler
	min slog.Leveler
}

func (f levelFloor) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= f.min.Level() && f.Handler.Enabled(ctx, l)
}

func (f levelFloor) WithAttrs(as []slog.Attr) slog.Handler {
	return levelFloor{Handler: f.Handler.WithAttrs(as), min: f.min}
}

func (f levelFloor) WithGroup(name string) slog.Handler {
	return levelFloor{Handler: f.Handler.WithGroup(name), min: f.min}
}

// logHandler writes the log to logcat with the priority of the level (gomobile writes stderr with the priority E).
type logHandler struct {
	p     Platform
	level slog.Leveler // the core: info, debug during a local diagnostic capture (question 643)
	attrs string
}

func (h *logHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	b.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
		return true
	})
	prio := PriorityInfo
	switch {
	case r.Level >= slog.LevelError:
		prio = PriorityError
	case r.Level >= slog.LevelWarn:
		prio = PriorityWarn
	case r.Level < slog.LevelInfo:
		prio = PriorityDebug
	}
	h.p.Log(prio, b.String())
	return nil
}

func (h *logHandler) WithAttrs(as []slog.Attr) slog.Handler {
	var b strings.Builder
	b.WriteString(h.attrs)
	for _, a := range as {
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
	}
	return &logHandler{p: h.p, level: h.level, attrs: b.String()}
}

func (h *logHandler) WithGroup(string) slog.Handler { return h }

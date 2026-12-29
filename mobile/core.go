package mobile

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/onboard"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"google.golang.org/protobuf/encoding/protojson"
)

// Version is the version of the core (set by the build).
var Version = "dev"

// Core is the Go core of the app: one for the agent directory of the app (Context.getFilesDir()/magrathea).
type Core struct {
	dir  string
	p    Platform
	log  *slog.Logger
	ring *agent.LogRing // the lines of the scope logs of the debug mode (question 535)
	keys *keystoreKeys
	neb  *inproc
	res  *resolver

	mu     sync.Mutex
	a      *agent.Agent
	cancel context.CancelFunc
	done   chan struct{}
	// onboard is the guided onboarding (plan 40 step d); nil: none.
	onboard *onboard.Session

	vpnMu   sync.Mutex // refresh runs also under mu (Start, Restart)
	lastVPN string
	// connected are the connected networks of the underlay (SetUnderlayNetworks; question 534). Under vpnMu.
	connected []netip.Prefix
	totpSeed  []byte // NewTOTP, until SetCredentials
	// idpCancel stops a running login with an IdP (release 0.36); nil: none runs.
	idpCancel context.CancelFunc
	// loginResult is the result of the confirmation of this phone at the last login (plan 68 §4.6). Under mu.
	loginResult string
	loginRenews bool // the agent renews after the last login (LoginRenews). Under mu.
	// factory makes the device of a TUN file descriptor (tests: a device without a kernel TUN).
	factory func(fd int) overlay.DeviceFactory
	change  pendingChange // the change of the last review of the admin functions (release 0.17)
	// vpnSwitches is the kill switch of Android at the last read of the app (release 0.35); nil: not read yet.
	vpnSwitches atomic.Pointer[apiv1.AndroidVpn]
	// powerSave is the battery saver of the phone (release 0.53, plan 65 §3.4): no report while it is on.
	powerSave atomic.Bool
	// The web GUI of the app (plan 46); nil: none runs.
	guiMu sync.Mutex
	gui   *webGUI
	// fellBack is the exit node whose traffic goes directly (plan 72, exitwatch.go); empty: none. Under vpnMu.
	fellBack    string
	exitTunnels gateway.Tunnels // the tunnel to the exit node: neb
	// conns are the new tunnels of this device (plan 65 §2), from the log of the Nebula of the core.
	conns *connstat.Recorder
	// The local diagnostic capture (plan 75, capture.go): one writer for all agents of the core; nil: not open yet.
	// level is the level of logcat and of the log of Nebula: debug during a capture.
	capMu   sync.Mutex
	capFile atomic.Pointer[capture.Capture]
	level   *slog.LevelVar
}

// NewCore returns the core for the directory.
func NewCore(dir string, p Platform) *Core {
	// The ring of the scope logs (question 535): the lines of the core, of the agent and of Nebula; logcat from info,
	// from debug during a local diagnostic capture (question 643; capture.go).
	ring := agent.NewLogRing()
	level := new(slog.LevelVar)
	h := ring.Handler(&logHandler{p: p, level: level})
	log := slog.New(h)
	keys := newKeystoreKeys(p, filepath.Join(dir, "keys"))
	res := newResolver()
	res.diag.setLog(log)
	c := &Core{dir: dir, p: p, log: log, ring: ring, keys: keys, res: res, level: level,
		factory: func(fd int) overlay.DeviceFactory { return overlay.NewFdDeviceFromConfig(&fd) }}
	// Nebula from the level info: its debug lines can come for each packet.
	// The ring marks its lines: a debug grant of an earlier text does not give them (S-467).
	nh := ring.NebulaHandler(&logHandler{p: p, level: level})
	// Plan 65 §2: the recorder of the new tunnels reads the lines of the handshakes first.
	c.conns = connstat.New(connstat.Options{})
	c.neb = &inproc{dir: dir, keys: keys, conns: c.conns, log: slog.New(c.conns.Handler(levelFloor{Handler: nh, min: level})),
		version: Version}
	c.exitTunnels = c.neb
	// The agent reports this version to the server nodes (release 0.19, plan 33); the CLI sets it in "agent".
	agent.Version = Version
	return c
}

// options are the agent options of the app.
func (c *Core) options() agent.Options {
	return agent.Options{Dir: c.dir, Log: c.log, LogRing: c.ring, Keys: c.keys, Nebula: (*coreNebula)(c), NoStub: true, UnderlayOnly: true,
		Switcher: (*coreSwitch)(c), AndroidVpn: c.vpnSwitches.Load, HostNetwork: c.hostNetwork,
		ExitFallBack: c.exitFallBack,
		// Plan 65 step b: the new tunnels from the recorder of the core, and a registry of the metrics only for the
		// scope metrics of the debug mode (not exported).
		Connects: c.connects, PowerSave: c.powerSave.Load, Registry: prometheus.NewRegistry(),
		Capture: c.captureFile(), CaptureChanged: c.captureChanged}
}

// connects are the new tunnels of the recorder of the core (none in a test without NewCore).
func (c *Core) connects() []connstat.Connect {
	if c.conns == nil {
		return nil
	}
	return c.conns.Snapshot()
}

// Enrolled reports whether the directory has an enrollment.
func (c *Core) Enrolled() bool {
	_, err := os.Stat(filepath.Join(c.dir, "agent.json"))
	return err == nil
}

// joinInfo is the result of Peek and Join (JSON).
type joinInfo struct {
	Network          string   `json:"network"`
	Fingerprint      string   `json:"fingerprint"` // hex: the user compares it with the administrator
	Endpoints        []string `json:"endpoints,omitempty"`
	DeviceID         string   `json:"device_id,omitempty"`
	State            string   `json:"state,omitempty"`
	VerificationCode string   `json:"verification_code,omitempty"`
}

// Peek reads a join descriptor (the text of a join file or of an MGJ1: QR code) without the network: the network
// name and the fingerprint for the confirmation of the user.
func (c *Core) Peek(text string) (string, error) {
	sd, err := joindesc.Parse(text)
	if err != nil {
		return "", err
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(joinInfo{Network: d.GetNetworkName(), Fingerprint: hex.EncodeToString(d.GetNetworkFingerprint()),
		Endpoints: d.GetEndpoints()})
	return string(b), nil
}

// Join enrolls the device. fingerprint is the fingerprint that the user confirmed (from Peek): the join stops when
// the verified network has another one.
func (c *Core) Join(text, name, fingerprint string) (string, error) {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return "", err
	}
	a := agent.New(c.options())
	resp, err := a.Join(context.Background(), text, name, "android", func(cf agent.Confirmation) bool {
		return strings.EqualFold(hex.EncodeToString(cf.Fingerprint), strings.TrimSpace(fingerprint))
	})
	if err != nil {
		return "", err
	}
	info := joinInfo{DeviceID: resp.GetDeviceId(), VerificationCode: resp.GetVerificationCode(),
		State: strings.ToLower(strings.TrimPrefix(resp.GetState().String(), "DEVICE_STATE_"))}
	b, _ := json.Marshal(info)
	return string(b), nil
}

// VPNConfig returns the configuration of the VpnService for the current generation (JSON, vpnSettings).
func (c *Core) VPNConfig() (string, error) {
	v, err := c.vpnSettings()
	if err != nil {
		return "", err
	}
	return v.json(), nil
}

// vpnSettings is the VPN configuration of the current generation with the connected networks of the underlay.
func (c *Core) vpnSettings() (*vpnSettings, error) {
	v, err := vpnConfig(c.dir)
	if err != nil {
		return nil, err
	}
	c.vpnMu.Lock()
	connected, fellBack := c.connected, c.fellBack
	c.vpnMu.Unlock()
	if v.Exit != "" && v.Exit == fellBack && !c.exitBlocked(v.KillSwitch) {
		v.fallBack()
	}
	v.excludeConnected(connected)
	return v, nil
}

// prepareTimeout limits the renewal before the start of Nebula (the app waits for Start).
const prepareTimeout = 15 * time.Second

// Start runs the control loop of the agent and Nebula with the TUN of the VpnService. The app makes the TUN with
// VPNConfig before.
func (c *Core) Start(fd int) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// S-36 (SR-2026-12-02): the core owns the descriptor; an error before Nebula takes it closes it (else the TUN of the
	// VpnService, with its routes, stays up without a reader).
	owned := true
	defer func() {
		if err != nil && owned {
			_ = syscall.Close(fd)
		}
	}()
	if c.a != nil {
		return appError("Magrathea runs already on this phone.")
	}
	a := agent.New(c.options())
	if err := a.Load(); err != nil {
		return err
	}
	// A start of the app is the connect of the user (release 0.33, ADR-0066): it ends a disconnect.
	if err := a.ClearDisconnect(); err != nil {
		return err
	}
	// The control loop runs only while the VPN is on: after a longer time off, renew the certificate (or install the
	// bootstrap certificate) before Nebula reads it (bug report of 2026-12-01).
	pctx, pcancel := context.WithTimeout(context.Background(), prepareTimeout)
	err = a.PrepareStart(pctx)
	pcancel()
	if err != nil {
		return err
	}
	owned = false // startNebula has it from here
	if err := c.startNebula(fd); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.a, c.cancel, c.done = a, cancel, done
	go func() {
		defer close(done)
		defer func() {
			// The control loop must not stop Nebula (plan 08): a panic ends only the loop.
			if r := recover(); r != nil {
				c.log.Error("agent loop stopped", "panic", fmt.Sprint(r))
			}
		}()
		if err := a.Run(ctx); err != nil {
			c.log.Error("agent loop", "error", err)
		}
	}()
	go c.watchExit(ctx) // plan 72
	return nil
}

// startNebula starts Nebula with the TUN and sets the DNS of the core. It owns the descriptor: Nebula closes the TUN
// after an error, but only when it took it. An error before that (the configuration, the PKI) closes it here (S-620).
func (c *Core) startNebula(fd int) (err error) {
	inner := c.factory(fd)
	taken := false
	defer func() {
		if err != nil && !taken {
			_ = syscall.Close(fd)
		}
	}()
	factory := func(cfg *config.C, l *slog.Logger, nets []netip.Prefix, routines int) (overlay.Device, error) {
		taken = true
		d, err := inner(cfg, l, nets, routines)
		if err != nil {
			return nil, err
		}
		return &dnsDevice{Device: d, r: c.res}, nil
	}
	if err := c.neb.start(factory); err != nil {
		return err
	}
	c.refresh(false)
	return nil
}

// Restart gives Nebula a new TUN (after Changed: Android can not change the routes of a running VpnService). After an
// error, Nebula does not run and the TUN is closed: the app must stop the VPN.
func (c *Core) Restart(fd int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a == nil {
		_ = syscall.Close(fd) // S-36
		return appError("Magrathea does not run on this phone: connect first.")
	}
	c.neb.stop()
	return c.startNebula(fd)
}

// Stop stops the control loop and Nebula.
func (c *Core) Stop() {
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.a, c.cancel, c.done = nil, nil, nil
	if cancel != nil {
		cancel() // under the lock: no step of watchExit after it
	}
	c.setExitFallBack("") // the next start tries the exit node again
	c.mu.Unlock()
	if cancel != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			c.log.Warn("the agent loop did not stop in 10 s")
		}
	}
	c.neb.stop()
}

// Disconnect is the switch of the user (release 0.33, ADR-0066): the agent checks the setting
// connection.user_disconnect, writes the state, stops Nebula and sends the last report "disconnected by the user".
// Then the app stops the VPN (Stop). An error (the device is always on) leaves the device connected.
func (c *Core) Disconnect() error {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return appError("Magrathea does not run on this phone: connect first.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return a.Disconnect(ctx, "the app")
}

// Forget is "Forget network" (release 0.33, plan 41 section 2.2): the app asked for the typed name of the network and for
// the lock of the phone (BiometricPrompt with the device credential) before. The agent sends the self-revocation and
// deletes its state; then the core deletes the Keystore keys and stops. When no node took the self-revocation (the
// answer has deleted false), only a second call with localOnly deletes the state. The result is the JSON of
// magrathea.local.v1.ForgetResponse; after deleted, the app stops the VPN and shows the join.
func (c *Core) Forget(network string, localOnly bool) (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	aliases := c.keys.aliases()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := a.Forget(ctx, network, localOnly, "the app")
	if err != nil {
		return "", err
	}
	if res.GetDeleted() {
		c.CloseWebGUI() // plan 46 §3.3
		c.Stop()
		for _, alias := range aliases {
			if err := c.p.DeleteKey(alias); err != nil {
				c.log.Warn("forget: a Keystore key stays", "alias", alias, "error", err)
			}
		}
	}
	b, err := protojson.Marshal(res)
	return string(b), err
}

// coreSwitch stops Nebula for the switch of the user; the start is the start of the VPN by the app (Start).
type coreSwitch Core

func (s *coreSwitch) StopNebula(context.Context) error {
	(*Core)(s).neb.stop()
	return nil
}

func (s *coreSwitch) StartNebula(context.Context) error {
	return errors.New("mobile: the app starts Nebula with the VPN (Connect)")
}

// Status returns the status of the device (JSON of magrathea.local.v1.GetStatusResponse), and the VPN. The app
// reads the tunnels with their path (direct, relay or none) and the names of the relays (plan 34): the Network tab.
func (c *Core) Status() (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	st := a.Status()
	if c.conns != nil {
		st.Connects = a.LocalConnectsOf(c.conns.Snapshot()) // the app is the user of the device
	}
	return statusJSON(st)
}

func statusJSON(st *localv1.GetStatusResponse) (string, error) {
	b, err := protojson.Marshal(st)
	return string(b), err
}

// Label returns the label of the internal value v of a kind ("state", "exit-mode", "certificate", "rule" or
// "document"), the same as in the other frontends; an unknown value stays as it is.
func Label(kind, v string) string {
	return labels.Value(kind, v)
}

// StateNotice returns the notice of this device in a state that is not active, with the next step and, while it
// waits, the verification code (plan 67 B11), for a status (the JSON of Status); empty: none.
func StateNotice(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return labels.StateNotice(st.GetDeviceState(), st.GetVerificationCode())
}

// UpdateNotices returns the texts about the device features that this agent lacks (plans/23, question 174), one
// for each line, for a status (the JSON of Status); empty: no update is necessary.
func UpdateNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return strings.Join(devfeature.Notices(st.GetUpdates(), st.GetUpdateRefused()), "\n")
}

// IdleNotices returns the texts about the idle limit and the confirmation limit (release 0.28, plan 35) for a status
// (the JSON of Status): the refusal of the server nodes, or the warning before the confirmation is due; empty: none.
func IdleNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return appLines(admin.IdleNotices(st, time.Now()), " (magrathea login, the TUI, the web GUI or the app)",
		" (magrathea admin device confirm-idle)")
}

// ConnectLines returns the newest tunnels that this device started (plan 65 section 2) for a status (the JSON of
// Status), one line for each, the newest first, at most 20; empty: none. The lines have no time: Go has no local time
// zone on Android, so the app shows the time (the field timeMs of the same entry of connects).
func ConnectLines(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	cs := st.GetConnects()
	lines := make([]string, 0, min(len(cs), 20))
	for _, c := range cs[:min(len(cs), 20)] {
		lines = append(lines, devclient.ConnectText(c))
	}
	return strings.Join(lines, "\n")
}

// errOff is the error of a function that needs the running core.
var errOff = appError("Connect first: the VPN is off.")

// appError is an error for the user of the app: the app shows the text as it is, so it is a sentence.
func appError(text string) error { return errors.New(text) }

// CloseTunnel closes the tunnel to the peer (a name or an overlay address); the next packet builds it again, direct or
// through a relay (release 0.28, plan 36). It returns the name of the closed tunnel.
func (c *Core) CloseTunnel(peer string) (string, error) {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return "", errOff
	}
	closed, err := a.CloseTunnels(peer, false)
	if err != nil {
		return "", err
	}
	c.log.Info("tunnel closed by the user", "peer", peer, "closed", closed)
	return strings.Join(closed, ", "), nil
}

// SetExit selects the exit node: a name, "off", or "" (the default of the offer). The result is JSON of
// magrathea.local.v1.LocalExit; the VPN configuration changes (Changed).
func (c *Core) SetExit(selection string) (string, error) {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return "", errOff
	}
	e, err := a.SetExit(selection)
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(e)
	return string(b), err
}

// Debug returns the debug session of this device and the queries of the debuggers (release 0.17, plans/29; JSON of
// magrathea.local.v1.GetDebugResponse).
func (c *Core) Debug() (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(a.DebugStatus())
	return string(b), err
}

// SetDebug turns the debug session on (for forMs milliseconds, the scopes separated by commas, empty: all; mcp: the
// queries of MCP sessions too) or off. It needs the running core: the agent signs the session and reports it.
func (c *Core) SetDebug(on bool, forMs int64, scopes string, mcp bool) error {
	return c.setDebug(&localv1.SetDebugRequest{On: on, ForMs: forMs, Scopes: splitScopes(scopes), Mcp: mcp})
}

// SetDebugMCPAlways sets the permanent consent for the queries of MCP sessions on this device.
func (c *Core) SetDebugMCPAlways(on bool) error {
	return c.setDebug(&localv1.SetDebugRequest{McpAlways: map[bool]string{true: "on", false: "off"}[on]})
}

// Grants returns the debug grants of this phone with their texts (release 0.40, plan 47, section 6.1; JSON of
// magrathea.local.v1.ListGrantsResponse): the agent checks the hash and the text of the limits.
func (c *Core) Grants() (string, error) {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return "", appError("Connect first to read the grants of this phone.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	gs, err := a.ListGrants(ctx)
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(&localv1.ListGrantsResponse{Grants: gs})
	return string(b), err
}

// SetGrant accepts the version with the hash (hex: the version that the app showed) of the debug grant, or withdraws
// it (accept false). The app asks for the lock of the phone first.
func (c *Core) SetGrant(id, hashHex string, accept bool) error {
	hash, err := hex.DecodeString(hashHex)
	if err != nil {
		return fmt.Errorf("mobile: the hash: %w", err)
	}
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return appError("Connect first to change a grant.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return a.SetGrant(ctx, &localv1.SetGrantRequest{DocumentId: id, Hash: hash, Accept: accept})
}

func (c *Core) setDebug(req *localv1.SetDebugRequest) error {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a == nil {
		return appError("Connect first to change the debug mode.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return a.SetDebug(ctx, req)
}

func splitScopes(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// agent returns the agent of the running core, or an agent of the directory (the app is not connected).
func (c *Core) agent() (*agent.Agent, error) {
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a != nil {
		return a, nil
	}
	a = agent.New(c.options())
	return a, a.Load()
}

// Settings returns the client settings (plans/24; JSON of magrathea.local.v1.GetSettingsResponse).
func (c *Core) Settings() (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(a.Settings())
	return string(b), err
}

// SetOverride sets the override of the user for a setting (value: JSON; empty: remove it; resetAll: remove all).
// The rule of the administrator decides whether it applies. The result is the settings (JSON).
func (c *Core) SetOverride(key, value string, resetAll bool) (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	if err := a.SetOverride(key, value, resetAll); err != nil {
		return "", err
	}
	return c.Settings()
}

// SetAdvanced turns the advanced mode on (confirmed: the user accepted the warning) or off.
func (c *Core) SetAdvanced(on, confirmed bool) (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	if err := a.SetAdvanced(on, confirmed); err != nil {
		return "", err
	}
	return c.Settings()
}

// SetUnderlayDNS gives the DNS servers of the underlay network (comma-separated; from the LinkProperties of the
// network that is not the VPN): the core forwards the names outside the zone to them.
//
// A list with a DNS server of the VPN is the own VPN (the field finding of 2026-12-23): the core ignores it and keeps
// the servers of the underlay.
func (c *Core) SetUnderlayDNS(servers string) {
	var own []string
	if v, err := vpnConfig(c.dir); err == nil {
		own = v.DNS
	}
	var list []string
	for _, s := range strings.Split(servers, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			if slices.Contains(own, a.String()) {
				c.log.Warn("the DNS servers of the underlay are those of the own VPN: ignored")
				return
			}
			list = append(list, a.String())
		}
	}
	c.res.setUpstream(list)
}

// SetUnderlayNetworks gives the connected networks of the underlay network (comma-separated prefixes; from the
// LinkProperties of the network that is not the VPN). A connected network that is more specific than an unsafe route
// stays on the underlay (question 534). When the VPN configuration changes, the core calls Changed, and the app
// makes a new TUN.
//
// A list with an own overlay address is the own VPN (the field finding of 2026-12-23): the core ignores it and keeps
// the networks of the underlay. Only the address decides, not the network: a real Wi-Fi can have the prefix of the
// overlay, and its overlap stays a warning.
func (c *Core) SetUnderlayNetworks(prefixes string) {
	if v, err := vpnConfig(c.dir); err == nil && ownAddress(v.Addresses, prefixes) {
		c.log.Warn("the networks of the underlay are those of the own VPN: ignored")
		return
	}
	list := parseConnected(prefixes)
	c.vpnMu.Lock()
	same := slices.Equal(c.connected, list)
	c.connected = list
	c.vpnMu.Unlock()
	if !same && c.conns != nil {
		c.conns.MarkNetworkChange() // plan 65 §2: the next tunnels have the cause "network"
	}
	if !same && c.Enrolled() {
		c.refresh(true)
	}
}

// refresh reads the zone view and the VPN configuration of the current generation; changed tells the app about a
// new VPN configuration.
func (c *Core) refresh(notify bool) {
	if c.reload() && notify {
		c.log.Info("the vpn configuration changed")
		c.p.Changed()
	}
}

// reload is refresh without the call of the app; it reports whether the VPN configuration changed.
func (c *Core) reload() bool {
	v, err := c.vpnSettings()
	if err != nil {
		c.log.Warn("vpn configuration", "error", err)
		return false
	}
	var addrs []netip.Addr
	for _, s := range v.DNS {
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	c.res.set(v.dnsFile(c.dir), addrs, v.inTunnel)
	j := v.json()
	c.vpnMu.Lock()
	changed := c.lastVPN != "" && c.lastVPN != j
	c.lastVPN = j
	c.vpnMu.Unlock()
	return changed
}

// coreNebula is the agent.Nebula of the core: the in-process Nebula, and after each reload the DNS and the VPN
// configuration.
type coreNebula Core

func (n *coreNebula) Reload() error {
	c := (*Core)(n)
	if err := c.neb.Reload(); err != nil {
		return err
	}
	c.refresh(true)
	return nil
}

func (n *coreNebula) Hostmap() ([]nebulactl.Tunnel, error) { return (*Core)(n).neb.Hostmap() }
func (n *coreNebula) CloseTunnel(vpnAddr string) error     { return (*Core)(n).neb.CloseTunnel(vpnAddr) }

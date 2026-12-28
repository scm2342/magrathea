package mobile

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/oidctest"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// startNode starts a server node of a new network and returns the join text of the owner.
func startNode(t *testing.T) string {
	t.Helper()
	text, _ := startNodeStop(t)
	return text
}

// startNodeStop is startNode with a function that stops the node (it can be called again).
func startNodeStop(t *testing.T) (string, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	dir := t.TempDir()
	res, err := servernode.Init(context.Background(), servernode.InitOptions{Dir: dir, Logger: quiet,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	leader := make(chan struct{})
	go func() {
		done <- servernode.RunWith(ctx, dir, servernode.RunOptions{Logger: quiet, OnLeader: func() { close(leader) }})
	}()
	select {
	case <-leader:
	case err := <-done:
		t.Fatalf("server: %v", err)
	case <-time.After(3 * time.Minute): // E-05: an election under the load of check
		t.Fatal("the server node did not become the leader")
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return res.JoinText, stop
}

// fakeDevice is a TUN without the kernel: Read blocks until Close.
type fakeDevice struct {
	nets   []netip.Prefix
	closed chan struct{}
	once   sync.Once
}

type blockQueue struct{ d *fakeDevice }

func (q blockQueue) Read() ([]tio.Packet, error) { <-q.d.closed; return nil, io.EOF }
func (q blockQueue) Write(p []byte) (int, error) { return len(p), nil }
func (q blockQueue) Close() error                { return nil }

func (d *fakeDevice) Close() error                          { d.once.Do(func() { close(d.closed) }); return nil }
func (d *fakeDevice) Activate() error                       { return nil }
func (d *fakeDevice) Networks() []netip.Prefix              { return d.nets }
func (d *fakeDevice) Name() string                          { return "fake" }
func (d *fakeDevice) RoutesFor(netip.Addr) routing.Gateways { return nil }
func (d *fakeDevice) Queues(n int) ([]tio.Queue, error)     { return []tio.Queue{blockQueue{d}}, nil }

// TestCore (plan 28, step 0.10b): the core joins with the Keystore keys, starts Nebula in the process with the TUN,
// gives the VPN configuration, runs the control loop, and stops.
func TestCore(t *testing.T) {
	joinText := startNode(t)
	p := newFakePlatform(t)
	c := NewCore(t.TempDir(), p)
	devices := 0
	c.factory = func(fd int) overlay.DeviceFactory {
		return func(_ *config.C, _ *slog.Logger, nets []netip.Prefix, _ int) (overlay.Device, error) {
			devices++
			if fd != 42+devices-1 {
				t.Errorf("device %d: fd %d", devices, fd)
			}
			return &fakeDevice{nets: nets, closed: make(chan struct{})}, nil
		}
	}
	if c.Enrolled() {
		t.Fatal("enrolled before the join")
	}
	peek, err := c.Peek(joinText)
	if err != nil {
		t.Fatal(err)
	}
	var info joinInfo
	if err := json.Unmarshal([]byte(peek), &info); err != nil || info.Network != "home" || len(info.Fingerprint) != 64 {
		t.Fatalf("peek %s: %v", peek, err)
	}
	// Another fingerprint than the one that the user saw: no join.
	if _, err := c.Join(joinText, "phone", strings.Repeat("0", 64)); err == nil || c.Enrolled() {
		t.Fatalf("join with another fingerprint: %v", err)
	}
	// The gate key/device-p256 opens with the version report of the node (after its election).
	var joined string
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		joined, err = c.Join(joinText, "phone", info.Fingerprint)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "(no report)") || time.Now().After(deadline) {
			t.Fatalf("join: %v", err)
		}
	}
	if err := json.Unmarshal([]byte(joined), &info); err != nil || info.State != "active" || info.DeviceID == "" {
		t.Fatalf("join %s: %v", joined, err)
	}
	if !c.Enrolled() || p.aliases() != 1 {
		t.Fatalf("enrolled %v, %d Keystore keys", c.Enrolled(), p.aliases())
	}

	vj, err := c.VPNConfig()
	if err != nil {
		t.Fatal(err)
	}
	var v vpnSettings
	if err := json.Unmarshal([]byte(vj), &v); err != nil || len(v.Addresses) == 0 || !strings.HasPrefix(v.Addresses[0], "10.87.") ||
		!contains(v.Routes, "10.87.0.0/16") || v.MTU == 0 || len(v.DNS) == 0 {
		t.Fatalf("vpn %s: %v", vj, err)
	}

	if err := c.Start(42); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(42); err == nil {
		t.Fatal("a second start")
	}
	if !c.neb.running() || devices != 1 {
		t.Fatalf("nebula running %v, %d devices", c.neb.running(), devices)
	}
	if _, err := c.neb.Hostmap(); err != nil {
		t.Fatal(err)
	}
	// The agent loop renews through the underlay API; the status has the certificates.
	deadline := time.Now().Add(30 * time.Second)
	for {
		s, err := c.Status()
		if err == nil && strings.Contains(s, `"deviceName":"phone"`) && strings.Contains(s, "operational") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %s: %v", s, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// The settings (plans/24): tun.mtu needs the advanced mode; then the VPN has the new MTU, and the app gets
	// Changed (a new TUN).
	if _, err := c.SetAdvanced(true, false); err == nil {
		t.Fatal("the advanced mode without the confirmation")
	}
	before := p.changed.Load()
	if _, err := c.SetOverride("tun.mtu", "1280", false); err == nil || !strings.Contains(err.Error(), "advanced mode") {
		t.Fatalf("an advanced override in the simple mode: %v", err)
	}
	sj, err := c.SetAdvanced(true, true)
	if err != nil || !strings.Contains(sj, `"advanced":true`) {
		t.Fatalf("advanced: %s %v", sj, err)
	}
	if sj, err = c.SetOverride("tun.mtu", "1280", false); err != nil {
		t.Fatal(err)
	}
	if mtu := vpnMTU(t, c); mtu != 1280 {
		t.Fatalf("MTU %d after the advanced mode (%s)", mtu, sj)
	}
	if p.changed.Load() == before {
		t.Fatal("no Changed after the new MTU")
	}
	// The debug mode (release 0.17): the session goes to the server node; the status shows it.
	if err := c.SetDebug(true, 3600_000, "state, logs", false); err != nil {
		t.Fatalf("debug on: %v", err)
	}
	var dbg struct {
		UntilMs   string   `json:"untilMs"`
		Scopes    []string `json:"scopes"`
		MCPAlways bool     `json:"mcpAlways"`
	}
	if dj, err := c.Debug(); err != nil || json.Unmarshal([]byte(dj), &dbg) != nil || strings.Join(dbg.Scopes, ",") != "logs,state" ||
		dbg.UntilMs == "" {
		t.Fatalf("debug %s: %v", dj, err)
	}
	if err := c.SetDebugMCPAlways(true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDebug(false, 0, "", false); err != nil {
		t.Fatalf("debug off: %v", err)
	}
	dbg.UntilMs, dbg.Scopes = "", nil
	if dj, _ := c.Debug(); json.Unmarshal([]byte(dj), &dbg) != nil || dbg.UntilMs != "" || !dbg.MCPAlways {
		t.Fatalf("debug after off: %s", dj)
	}
	// The credentials and the login of the owner (plans/13).
	who, err := c.WhoAmI()
	if err != nil || !strings.Contains(who, `"login":"alice"`) || strings.Contains(who, `"hasCredentials":true`) {
		t.Fatalf("whoami %s: %v", who, err)
	}
	tj, err := c.NewTOTP()
	if err != nil {
		t.Fatal(err)
	}
	var acct totpAccount
	if err := json.Unmarshal([]byte(tj), &acct); err != nil || !strings.HasPrefix(acct.URI, "otpauth://totp/") {
		t.Fatalf("totp %s: %v", tj, err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(acct.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetCredentials("setup", "short", "000000"); err == nil {
		t.Fatal("a short password")
	}
	const password = "a long password of alice"
	cj, err := c.SetCredentials("setup", password, credential.TOTPCode(seed, credential.TOTPStep(time.Now())))
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	if err := json.Unmarshal([]byte(cj), &codes); err != nil || len(codes) == 0 {
		t.Fatalf("recovery codes %s: %v", cj, err)
	}
	// Plan 67 B8 (ANDROID-07): an error of a server node has the text of errtext with the next step in the app.
	if _, err := c.Devices(); err == nil || !strings.Contains(err.Error(), "Log in again in Settings, Account") ||
		strings.HasPrefix(err.Error(), "unauthenticated: ") {
		t.Fatalf("devices without a session: %v", err)
	}
	if err := c.Login("a wrong password", "", codes[0]); err == nil {
		t.Fatal("a login with a wrong password")
	}
	if err := c.Login(password, "", codes[0]); err != nil {
		t.Fatalf("login with a recovery code: %v", err)
	}
	if who, err = c.WhoAmI(); err != nil || !strings.Contains(who, `"session":`) {
		t.Fatalf("whoami after the login %s: %v", who, err)
	}
	// The admin functions (release 0.17, question 134): the devices, the proposals, "add device" with its review.
	// Plan 67 B7 (ANDROID-14): only the devices that wait; the active phone is in the total.
	if dj, err := c.Devices(); err != nil || dj != `{"devices":[],"total":1}` {
		t.Fatalf("devices %s: %v", dj, err)
	}
	if pj, err := c.Proposals(); err != nil || pj != `{"proposals":[]}` {
		t.Fatalf("proposals %s: %v", pj, err)
	}
	if _, err := c.Confirm("", ""); err == nil {
		t.Fatal("a confirmation without a review")
	}
	rj, err := c.ReviewAddDevice()
	if err != nil || !strings.Contains(rj, `"title":"Add a device"`) || !strings.Contains(rj, "active at once") {
		t.Fatalf("review add device %s: %v", rj, err)
	}
	res, err := c.Confirm("", "")
	if err != nil || !strings.Contains(res, `"join_text":"MGJ1:`) || !strings.Contains(res, `"mode":"auto"`) {
		t.Fatalf("add device %s: %v", res, err)
	}
	if _, err := c.Confirm("", ""); err == nil {
		t.Fatal("a second confirmation of the same review")
	}
	// The login with an IdP (release 0.36, question 352): the core gives the link to the listener (the Custom Tab of
	// the app), and the IdP sends the browser back to the loopback listener of the core.
	idp := oidctest.New("mg-native")
	defer idp.Close()
	ctx := context.Background()
	cl, err := c.client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, err := cl.PutIdpOp(ctx, admin.IdpSpec{Name: "corp", Issuer: idp.Issuer, InsecureHTTP: true,
		Clients: []admin.IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Submit(ctx, admin.Op(op)); err != nil {
		t.Fatalf("the IdP: %v", err)
	}
	link, err := cl.LinkUserIdpOp(ctx, "alice", "corp", "sub-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Submit(ctx, admin.Op(link)); err != nil {
		t.Fatalf("the account: %v", err)
	}
	idp.Subject = "sub-alice"
	opener := &fakeOpener{t: t}
	if err := c.LoginIdp("corp", opener); err != nil || opener.opened == 0 {
		t.Fatalf("the login with the IdP: %v (%d links)", err, opener.opened)
	}
	if who, err = c.WhoAmI(); err != nil || !strings.Contains(who, `"idpAccount":"corp"`) ||
		!strings.Contains(who, `"localCredentials":"refused"`) || !strings.Contains(who, `"oidc:corp"`) {
		t.Fatalf("whoami after the login with the IdP %s: %v", who, err)
	}
	if err := c.Logout(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.sessionPath()); !os.IsNotExist(err) {
		t.Fatalf("the session file after the logout: %v", err)
	}
	// A new TUN (after Changed).
	if err := c.Restart(43); err != nil || devices != 2 || !c.neb.running() {
		t.Fatalf("restart: %v, %d devices", err, devices)
	}
	if err := c.neb.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	// The switch of the user (release 0.33, ADR-0066): Disconnect stops Nebula and keeps the state; the next Start
	// (the connect of the app) ends it.
	if s, _ := c.Status(); !strings.Contains(s, `"disconnectPermitted":true`) {
		t.Fatalf("status without disconnectPermitted: %s", s)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if c.neb.running() {
		t.Fatal("nebula runs after Disconnect")
	}
	c.Stop()
	if s, _ := c.Status(); !strings.Contains(s, `"disconnectedMs"`) || !strings.Contains(s, `"disconnectedBy":"the app"`) {
		t.Fatalf("status after Disconnect: %s", s)
	}
	if err := c.Disconnect(); err == nil {
		t.Fatal("Disconnect without the running core")
	}
	if err := c.Start(44); err != nil || !c.neb.running() {
		t.Fatalf("start after Disconnect: %v", err)
	}
	if s, _ := c.Status(); strings.Contains(s, `"disconnectedMs"`) {
		t.Fatalf("status after the connect: %s", s)
	}
	c.Stop()
	if err := c.SetDebug(true, 0, "", false); err == nil || !strings.Contains(err.Error(), "Connect first") {
		t.Errorf("debug without the running core: %v", err)
	}
	if c.neb.running() {
		t.Fatal("nebula runs after Stop")
	}
	if err := c.Restart(45); err == nil {
		t.Fatal("restart after Stop")
	}
	// "Forget network" (release 0.33, plan 41 §2.2): the typed name; the node revokes the device; the state and the
	// Keystore keys go.
	if _, err := c.Forget("other", false); err == nil {
		t.Fatal("forget with another name")
	}
	fj, err := c.Forget("home", false)
	if err != nil || !strings.Contains(fj, `"revoked":true`) || !strings.Contains(fj, `"deleted":true`) {
		t.Fatalf("forget: %s %v", fj, err)
	}
	if c.Enrolled() || p.aliases() != 0 {
		t.Fatalf("after the forget: enrolled %v, %d Keystore keys", c.Enrolled(), p.aliases())
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func vpnMTU(t *testing.T, c *Core) int {
	t.Helper()
	vj, err := c.VPNConfig()
	if err != nil {
		t.Fatal(err)
	}
	var v vpnSettings
	if err := json.Unmarshal([]byte(vj), &v); err != nil {
		t.Fatal(err)
	}
	return v.MTU
}

// TestStartClosesTheTUN (S-36, SR-2026-12-02): when Start or Restart fails before Nebula takes the descriptor of the
// TUN, the core closes it (before: the interface of the VpnService with its routes stayed up without a reader).
func TestStartClosesTheTUN(t *testing.T) {
	c := NewCore(t.TempDir(), newFakePlatform(t)) // not joined: Load fails
	tun := func() int {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		fd, err := syscall.Dup(int(r.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	closed := func(fd int) bool {
		var st syscall.Stat_t
		return syscall.Fstat(fd, &st) == syscall.EBADF
	}
	fd := tun()
	if err := c.Start(fd); err == nil {
		t.Fatal("Start of a core that has not joined")
	}
	if !closed(fd) {
		t.Error("the failed Start did not close the TUN")
		_ = syscall.Close(fd)
	}
	fd = tun()
	if err := c.Restart(fd); err == nil {
		t.Fatal("Restart of a core that does not run")
	}
	if !closed(fd) {
		t.Error("the failed Restart did not close the TUN")
		_ = syscall.Close(fd)
	}
	// S-620: the core runs, and Nebula fails before it takes the TUN (here: no nebula.yml in the generation).
	c.a = agent.New(c.options())
	fd = tun()
	if err := c.Restart(fd); err == nil {
		t.Fatal("Restart without a nebula.yml")
	}
	if !closed(fd) {
		t.Error("Restart with a Nebula that did not start did not close the TUN")
		_ = syscall.Close(fd)
	}
	if c.neb.running() {
		t.Error("Nebula runs after the failed Restart")
	}
}

// fakeOpener is the Custom Tab: it follows the link to the redirect, as a browser with a session at the IdP.
type fakeOpener struct {
	t       *testing.T
	opened  int
	noFetch bool // count only
}

func (f *fakeOpener) Open(u string) {
	f.opened++
	if f.noFetch {
		return
	}
	resp, err := http.Get(u)
	if err != nil {
		f.t.Errorf("the browser: %v", err)
		return
	}
	resp.Body.Close()
}

// TestIdpLink (S-136, SR-2026-12-05): the core opens only an https link of the node (or http to the loopback); an
// intent: or a file: link of a compromised node does not go to the Custom Tab.
func TestIdpLink(t *testing.T) {
	for _, c := range []struct {
		url  string
		open bool
	}{
		{"https://idp.example.com/auth?x=1", true},
		{"http://127.0.0.1:4711/oidc/callback", true},
		{"intent://scan/#Intent;scheme=zxing;end", false},
		{"file:///sdcard/x.html", false},
		{"http://idp.example.com/auth", false},
		{"javascript:alert(1)", false},
	} {
		o := &fakeOpener{t: t, noFetch: true}
		err := openIdpLink(o, c.url)
		if (err == nil) != c.open || (o.opened == 1) != c.open {
			t.Errorf("%s: error %v, opened %d", c.url, err, o.opened)
		}
	}
}

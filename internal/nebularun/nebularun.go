// Package nebularun runs the Nebula data plane in this process: `magrathea nebula` (ADR-0009, plans/18).
// It does the same as the main function of upstream Nebula (cmd/nebula), so that `magrathea nebula` behaves
// like `nebula`: configuration, logging, SIGHUP reload, local control socket and the systemd ready signal.
package nebularun

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/dpapi"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/nebulalog"
	"github.com/scm2342/magrathea/internal/svcstop"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/util"
)

// Main runs `magrathea nebula [-config <file>] [-test] [ctl <command> [args]]` and returns the exit code.
func Main(args []string, build string) int {
	fs := flag.NewFlagSet("magrathea nebula", flag.ContinueOnError)
	run := Setup(fs, build)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return run()
}

// Setup registers the flags of `magrathea nebula` on fs and returns the function that runs it after the parse (the
// command tree of the binary and its shell completion use the flags).
func Setup(fs *flag.FlagSet, build string) func() int {
	configPath := fs.String("config", "", "path of the Nebula configuration `file` or directory")
	configTest := fs.Bool("test", false, "test the configuration; a non-zero exit code means a faulty configuration")
	setResolved := fs.Bool("resolved", true, "set the DNS of the host from dns.json next to the configuration: the link DNS of "+
		"systemd-resolved, on macOS a file in /etc/resolver, on OpenBSD and FreeBSD a forward zone of unbound")
	forwardOther := fs.Bool("forward-other", false, "a gateway or an exit node: when Magrathea turns on the IP "+
		"forwarding, also forward the traffic between the other interfaces of the host (for example for Docker, "+
		"libvirt or LXD); default: only the traffic of the overlay")
	firewall := fs.String("firewall", firewallDefault, "the firewall `mode` of this host (Linux; a gateway, an exit node, the kill switch): managed "+
		"(the table magrathea, the NAT and the forwarding), protect (only the rules that protect; the host admin sets "+
		"the NAT and the forwarding) or off (no rules of Magrathea; the host admin sets all, also the protections and "+
		"the kill switch)")
	return func() int {
		mode, err := gateway.ParseMode(*firewall)
		if err == nil {
			err = hostMode(mode) // OpenBSD and FreeBSD: only off (plan 57 step e)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "magrathea nebula:", err)
			return 2
		}
		return run(fs, build, *configPath, *configTest, *setResolved, *forwardOther, mode)
	}
}

func run(fs *flag.FlagSet, build, configPath string, configTest, setResolved, forwardOther bool, mode string) int {
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "magrathea nebula: -config is necessary")
		return 2
	}
	if rest := fs.Args(); len(rest) > 0 {
		if rest[0] != "ctl" {
			fmt.Fprintf(os.Stderr, "magrathea nebula: unknown word %q (use: ctl <command>)\n", rest[0])
			return 2
		}
		return ctl(configPath, rest[1:])
	}

	out, tee := logOutput(os.Stdout)
	// Plan 65 §2: the new tunnels of this host, in a file of the runtime folder for the agent (none without one).
	connects := runtimePath(connstat.FileName)
	var rec *connstat.Recorder
	if connects != "" {
		rec = connstat.New(connstat.Options{LocalAddrs: localAddrs})
	}
	l := newRecordedLogger(out, rec)
	c := config.NewC(l)
	if err := c.Load(configPath); err != nil {
		fmt.Fprintf(os.Stderr, "magrathea nebula: load config: %v\n", err)
		return 1
	}
	// ADR-0062: an encrypted Nebula key (nebula.key.enc): decrypted in memory with the credential nebula-key, after the
	// load and after each reload (this callback runs before the callbacks of Nebula: they read the key from the
	// settings).
	// The wrapping key is read once: the pipe of the supervisor of macOS can not be read again (ADR-0080).
	wrap, wrapErr := nebulaWrap()
	if err := sealedKey(c, wrap, wrapErr); err != nil {
		fmt.Fprintf(os.Stderr, "magrathea nebula: %v\n", err)
		return 1
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := sealedKey(c, wrap, wrapErr); err != nil {
			l.Error("the encrypted Nebula key", "error", err)
			r.Failed()
		}
	})
	if err := logging.ApplyConfig(l, c); err != nil {
		fmt.Fprintf(os.Stderr, "magrathea nebula: logging config: %v\n", err)
		return 1
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("Failed to reconfigure logger on reload", "error", err)
			r.Failed()
		}
	})
	// Plan 75: during a local diagnostic capture, each line also into the stream file for the agent.
	captureStream(l, tee, c)
	c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) { captureStream(l, tee, c) })

	// Keys that Nebula applies only at its start (plan 31, question 167: listen.port behind a port forward): after a
	// reload that changes one, Nebula stops; systemd (Restart=always) or magrathea up starts it again.
	var restartCtrl atomic.Pointer[nebula.Control]
	c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) {
		for _, k := range restartKeys {
			if c.HasChanged(k) {
				l.Warn("a key that needs a restart changed: Nebula stops and starts again", "key", k)
				go func() {
					time.Sleep(time.Second) // after the answer to the reload
					if ctrl := restartCtrl.Load(); ctrl != nil {
						ctrl.Stop()
					}
				}()
				return
			}
		}
	})

	ctrl, err := nebula.Main(c, configTest, build, l, nil)
	if err != nil {
		util.LogWithContextIfNeeded("Failed to start", err, l)
		return 1
	}
	if configTest {
		return 0
	}
	if err := ctrl.Start(); err != nil {
		util.LogWithContextIfNeeded("Error while running", err, l)
		return 1
	}
	restartCtrl.Store(ctrl)
	local := localapi.Wire(ctrl.Context(), l, c, ctrl.Commands(), ctrl.InfoHandler())
	// A subnet gateway (plans/24): forwarding, NAT and the site block from routing.json next to the configuration.
	g := &gateway.Keeper{Path: filepath.Join(filepath.Dir(configPath), gateway.FileName), Log: l,
		Tunnels: tunnels{ctrl}, ForwardOther: forwardOther, Mode: mode, StatusPath: runtimePath(gateway.StatusFile),
		MarkerPath: runtimePath(gateway.MarkerFile), Forwarding: hostForwarding()}
	if err := hostDevice(l, ctrl.Device().Name()); err != nil {
		// Fail closed (S-362): the pf rules use the group; the supervisor starts Nebula again.
		l.Error("Nebula stops", "error", err)
		ctrl.Stop()
		return 1
	}
	if setResolved {
		// The overlay DNS (plans/21, question 86): after the interface is up, and again after each change. The DNS of
		// an exit node falls back with its full tunnel (g.FallBack).
		go hostdns.NewKeeper(filepath.Join(filepath.Dir(configPath), zone.FileName), l, g.FallBack,
			runtimePath(hostdns.StatusFile)).Run(ctrl.Context())
	}
	go g.Run(ctrl.Context())
	if tee != nil {
		go tee.Run(ctrl.Context()) // question 535: the lines for the scope logs of the debug mode
	}
	if rec != nil {
		go rec.Run(ctrl.Context(), connects)
	}
	go ctrl.ShutdownBlock()
	go func() { // Windows: the service stops its Nebula child through the standard input (svcstop)
		select {
		case <-svcstop.Requested():
			ctrl.Stop()
		case <-ctrl.Context().Done():
		}
	}()
	notifyReady()

	err = ctrl.Wait()
	local.Stop()
	if rec != nil {
		rec.Close(connects) // R-16: no new tunnels stay in the runtime folder after the stop
	}
	if err != nil {
		l.Error("Nebula stopped due to fatal error", "error", err)
		stopTee(tee)
		return 2
	}
	l.Info("Goodbye")
	stopTee(tee)
	return 0
}

// logOutput returns the writer of the log of Nebula: the standard output (the system log), and with a runtime folder
// also the tee of the lines for the agent (question 535: the scope logs of the debug mode; nebulalog). The tee is nil
// without a runtime folder.
func logOutput(stdout io.Writer) (io.Writer, *nebulalog.Tee) {
	path := runtimePath(nebulalog.FileName)
	if path == "" {
		return stdout, nil
	}
	tee := nebulalog.NewTee(path)
	return io.MultiWriter(stdout, tee), tee
}

// localAddrs are the addresses of the interfaces of the host: a change between two handshakes is a change of the
// network (connstat.CauseNetwork).
func localAddrs() []string {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

// captureStream starts or stops the stream file of the tee by the key magrathea.capture of the configuration.
func captureStream(l *slog.Logger, tee *nebulalog.Tee, c *config.C) {
	if tee == nil {
		return
	}
	// S-652: the level of the client setting log.level, under the level debug of the capture.
	ring := nebulalog.LineLevel("level=" + c.GetString("magrathea.capture_log_level", "info"))
	if err := tee.SetStream(c.GetBool("magrathea.capture", false), ring); err != nil {
		l.Warn("the stream file of the capture", "error", err)
	}
}

// stopTee writes the lines for the agent, and removes the stream file of a capture (S-662: the lines of a capture
// do not stay in the runtime folder after the stop; the agent reads the stream file each second).
func stopTee(tee *nebulalog.Tee) {
	if tee != nil {
		_ = tee.Flush()
		_ = tee.SetStream(false, slog.LevelInfo)
	}
}

// runtimePath is a file of the gateway keeper in the runtime directory of the unit (RUNTIME_DIRECTORY of systemd,
// group magrathea): the status for the agent (plan 54) and the markers of the forwarding (S-256); empty without one.
func runtimePath(name string) string {
	dir := runtimeDir(os.Getenv("RUNTIME_DIRECTORY"), listSeparator)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, name)
}

// restartKeys are the keys of the Nebula configuration of Magrathea that apply only at the start of Nebula.
var restartKeys = []string{"listen.port"}

// tunnels is the view of the gateway keeper on Nebula: the tunnel to the exit node (plans/24).
type tunnels struct{ c *nebula.Control }

func (t tunnels) Up(addr netip.Addr) bool { return t.c.GetHostInfoByVpnAddr(addr, false) != nil }
func (t tunnels) Connect(addr netip.Addr) { t.c.CreateTunnel(addr) }

func ctl(configPath string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "magrathea nebula ctl: a command is necessary (for example: version, reload, list-hostmap)")
		return 2
	}
	cl, err := nebulactl.FromConfig(configPath, 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "magrathea nebula ctl: %v\n", err)
		return 1
	}
	res, err := cl.Invoke(args[0], nil, args[1:]...)
	if len(res) > 0 {
		fmt.Println(string(res))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "magrathea nebula ctl: %v\n", err)
		return 1
	}
	return 0
}

// notifyReady sends READY=1 to systemd if NOTIFY_SOCKET is set (Type=notify units).
func notifyReady() {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	conn, err := net.DialTimeout("unixgram", sock, time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte("READY=1"))
}

// DPAPIKeyEnv names the file of the DPAPI blob of nebula-key (Windows, plan 52 §4): the service Magrathea sets it.
const DPAPIKeyEnv = "MAGRATHEA_DPAPI_KEY"

// nebulaWrap returns the wrapping key nebula-key: the credential of the unit (ADR-0062), the DPAPI blob of Windows
// (plan 52 §4), or the pipe of the root supervisor of macOS (ADR-0080); nil: none.
func nebulaWrap() ([]byte, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		wrap, err := os.ReadFile(filepath.Join(dir, "nebula-key"))
		if err != nil {
			return nil, fmt.Errorf("the credential nebula-key: %w", err)
		}
		return wrap, nil
	}
	if path := os.Getenv(DPAPIKeyEnv); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("the wrapping key nebula-key: %w", err)
		}
		return dpapi.Unprotect(b, "nebula-key")
	}
	return keystore.ReadPassedKeys(32)
}

// sealedKey replaces the path of an encrypted Nebula key (pki.key ends with .enc) with the decrypted PEM, with the
// wrapping key wrap (nebulaWrap; its error wrapErr). The key stays in memory; Nebula reads an inline PEM.
func sealedKey(c *config.C, wrap []byte, wrapErr error) error {
	path := c.GetString("pki.key", "")
	if !strings.HasSuffix(path, ".enc") {
		return nil
	}
	if wrapErr != nil {
		return wrapErr
	}
	if wrap == nil {
		return fmt.Errorf("pki.key %s is encrypted, and Nebula has no wrapping key (the credential nebula-key of the "+
			"unit, nebula-key.dpapi, or the keys of magrathea service)", path)
	}
	ks, err := keystore.New(filepath.Dir(path), wrap)
	if err != nil {
		return err
	}
	key, err := ks.Read(filepath.Base(path))
	if err != nil {
		return err
	}
	pki, ok := c.Settings["pki"].(map[string]any)
	if !ok {
		return errors.New("the configuration has no section pki")
	}
	pki["key"] = string(key)
	return nil
}

// listSeparator separates the folders of RUNTIME_DIRECTORY: ":" of systemd; ";" on Windows, where a path has ":".
var listSeparator = filepath.ListSeparator

// runtimeDir is the first folder of the list env.
func runtimeDir(env string, sep rune) string {
	dir, _, _ := strings.Cut(env, string(sep))
	return dir
}

// NebulaWrap returns the wrapping key nebula-key of the unit (for the bridge identities of plan 58: the unit of the
// bridges loads the same credential).
func NebulaWrap() ([]byte, error) { return nebulaWrap() }

// SealedKey replaces an encrypted pki.key of c with the decrypted PEM (sealedKey).
func SealedKey(c *config.C, wrap []byte, wrapErr error) error { return sealedKey(c, wrap, wrapErr) }

// NewLogger returns the logger of Nebula (without the messages of unreachable hosts).
func NewLogger(w io.Writer) *slog.Logger { return newLogger(w) }

// NotifyReady sends READY=1 to systemd if NOTIFY_SOCKET is set.
func NotifyReady() { notifyReady() }

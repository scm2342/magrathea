//go:build linux || darwin || openbsd || freebsd

package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// serviceMain runs `magrathea service` (release 0.34, plan 42 §2.4, question 310): a device without systemd (Alpine
// with OpenRC; macOS with launchd, plan 51). Root supervises the two processes of the systemd units with the same users
// and capabilities: the agent as the user magrathea (only CAP_NET_BIND_SERVICE), Nebula as magrathea-nebula with the
// group magrathea (only CAP_NET_ADMIN). On macOS the agent runs as _magrathea, and Nebula as root (serviceUsers). Nebula runs while the configuration exists and the file disconnected does not (the switch of
// ADR-0066: the agent writes the file and waits for the control socket). A crash of the agent does not stop Nebula
// (ADR-0009). The output of both goes to the output of the service, not through a pipe.
func serviceMain(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", defaultAgentDir, agentDirHelp)
	tun := fs.String("tun-dev", defaultTunDev, "TUN device of Nebula")
	nebulaSock := fs.String("nebula-socket", defaultNebulaSocket, "the control socket of Nebula")
	agentSock := fs.String("socket", defaultSocket, agentSocketHelp)
	joinFile := fs.String("join-file", "/etc/magrathea/join.mgjoin", "the join `file` of a declarative join (magrathea agent -join-file)")
	metrics := fs.String("metrics-listen", "127.0.0.1:9465", "address of /metrics, /healthz and /readyz of the agent (empty: none)")
	firewall := fs.String("firewall", "", "the firewall `mode` of this host for Nebula (Linux): managed (default), "+
		"protect or off (magrathea nebula -firewall)")
	forwardOther := fs.Bool("forward-other", false, "magrathea nebula -forward-other (a gateway or an exit node)")
	withHooks := fs.Bool("hooks", false, "also run the local hooks of the host admin (magrathea hooks, as root; "+
		"off by default)")
	server := fs.Bool("server", false, "a server node (OpenBSD and FreeBSD): the signer, the server and the Nebula of "+
		"the node (-dir, -socket, -tun-dev, -join-file and -hooks are for a device)")
	serverMetrics := fs.String("server-metrics-listen", "127.0.0.1:9464", "address of /metrics of the server node "+
		"(with -server)")
	return func() int {
		log := slog.New(slog.NewTextHandler(stderr, nil)).With("component", "service")
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea service: %v\n", err)
			return 1
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea service [-dir "+defaultAgentDir+"] (root; for a host without systemd)")
			return 2
		}
		if *firewall != "" {
			if _, err := gateway.ParseMode(*firewall); err != nil {
				fmt.Fprintln(stderr, "magrathea service:", err)
				return 2
			}
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary (the service of OpenRC, launchd or rc.d starts it)"))
		}
		if *server {
			return serverService(x, *serverMetrics, *firewall, *forwardOther)
		}
		if err := serviceHostCheck(); err != nil {
			return fail(err)
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		agentUser, err := serviceCred(serviceUsers.agent, serviceUsers.group)
		if err != nil {
			return fail(err)
		}
		nebulaUser, err := serviceNebulaCred()
		if err != nil {
			return fail(err)
		}
		sockGid, sockMode, err := serviceSocketDir(agentUser.Gid)
		if err != nil {
			return fail(err)
		}
		// The directories of the units (StateDirectory, RuntimeDirectory): owner, group and mode.
		for _, d := range []struct {
			path     string
			uid, gid uint32
			mode     os.FileMode
		}{
			{*dir, agentUser.Uid, agentUser.Gid, 0o750},
			{filepath.Dir(*nebulaSock), nebulaUser.Uid, agentUser.Gid, 0o750},
			{filepath.Dir(*agentSock), agentUser.Uid, sockGid, sockMode},
		} {
			if err := serviceDir(d.path, d.uid, d.gid, d.mode); err != nil {
				return fail(err)
			}
		}
		// The TUN device (Alpine) and the restrictions of the units that a process can set itself (S-100).
		if err := serviceSetup(); err != nil {
			return fail(err)
		}
		// S-182: on macOS the service writes its log itself and rotates it; the children write into a pipe.
		childOut, logw, err := serviceOutput()
		if err != nil {
			return fail(err)
		}
		if logw != nil {
			stderr = logw
			log = slog.New(slog.NewTextHandler(logw, nil)).With("component", "service")
		}
		// The wrapping keys of the device keys for the children through a pipe (no file): none on Alpine and on macOS
		// (ADR-0081); a state that needs the keychain is refused.
		agentKeys, nebulaKey, err := serviceKeys(*dir)
		if err != nil {
			return fail(err)
		}
		env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + *dir, serviceParentEnv()}
		startAgent := func() (*exec.Cmd, chan error, error) {
			c := exec.Command(self, "agent", "-dir", *dir, "-nebula-socket", *nebulaSock, "-nebula-socket-group",
				serviceUsers.group, "-tun-dev", *tun, "-socket", *agentSock, "-socket-group", serviceUsers.socketGroup,
				"-settings-group", serviceUsers.settingsGroup, "-nebula-supervised", "-metrics-listen", *metrics,
				"-join-file", *joinFile)
			c.Env, c.Dir = env, *dir
			c.Stdout, c.Stderr = childOutputs(childOut)
			c.SysProcAttr = serviceAttr(agentUser, capNetBindService)
			if agentKeys != nil {
				if err := keystore.PassKeys(c, agentKeys); err != nil {
					return nil, nil, err
				}
			}
			err := c.Start()
			for _, f := range c.ExtraFiles {
				f.Close()
			}
			if err != nil {
				return nil, nil, err
			}
			done := make(chan error, 1)
			go func() { done <- c.Wait() }()
			return c, done, nil
		}
		nebulaArgs, nebulaEnv := serviceNebulaArgs(*dir, *nebulaSock, *firewall, *forwardOther)
		n := &serviceNebula{self: self, dir: *dir, sock: *nebulaSock, cred: nebulaUser, env: append(env, nebulaEnv...),
			args: nebulaArgs, log: log, key: nebulaKey,
			out: childOut}
		sigs := make(chan os.Signal, 2)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigs)
		var hk *serviceHooks
		if *withHooks {
			hk = &serviceHooks{self: self, args: serviceHooksArgs(*agentSock, *dir), env: env, out: childOut, log: log}
		}
		agentCmd, agentDone, err := startAgent()
		if err != nil {
			return fail(err)
		}
		log.Info("magrathea service started", "dir", *dir, "agent", agentCmd.Process.Pid)
		var backoff time.Duration
		started, restartAt := time.Now(), time.Time{}
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-sigs:
				if agentCmd != nil {
					_ = agentCmd.Process.Signal(syscall.SIGTERM)
					select {
					case <-agentDone:
					case <-time.After(10 * time.Second):
						_ = agentCmd.Process.Kill()
						<-agentDone
					}
				}
				hk.stop()
				n.stop()
				log.Info("magrathea service stopped")
				return 0
			case err := <-agentDone:
				// The agent stopped (a crash, or after "Forget network"): Nebula continues; the agent starts again
				// after the backoff. The loop does not sleep (S-104): it supervises Nebula and takes a stop.
				backoff = serviceBackoff(backoff, time.Since(started))
				restartAt, agentCmd, agentDone = time.Now().Add(backoff), nil, nil
				log.Warn("the agent stopped; it starts again", "error", err, "in", backoff)
			case <-tick.C:
				n.ensure()
				hk.ensure()
				if agentCmd == nil && !time.Now().Before(restartAt) {
					if agentCmd, agentDone, err = startAgent(); err != nil {
						n.stop()
						hk.stop() // S-297
						return fail(err)
					}
					started = time.Now()
				}
			}
		}
	}
}

// serviceHooksArgs are the arguments of the local hooks under the service (release 0.44): the socket and the state
// directory of its agent.
func serviceHooksArgs(socket, dir string) []string {
	return []string{"hooks", "-socket", socket, "-agent-dir", dir}
}

// serviceHooks is the child `magrathea hooks` of the service (-hooks, release 0.44): root, as the unit
// magrathea-hooks.service; started again with the backoff of the agent when it stops. A nil *serviceHooks does nothing.
type serviceHooks struct {
	self               string
	args, env          []string
	out                *os.File
	log                *slog.Logger
	cmd                *exec.Cmd
	done               chan error
	backoff            time.Duration
	started, restartAt time.Time
}

// ensure starts the hooks when they do not run and the backoff is over, and notes a stop.
func (h *serviceHooks) ensure() {
	if h == nil {
		return
	}
	if h.cmd != nil {
		select {
		case err := <-h.done:
			h.backoff = serviceBackoff(h.backoff, time.Since(h.started))
			h.cmd, h.restartAt = nil, time.Now().Add(h.backoff)
			h.log.Warn("the local hooks stopped; they start again", "error", err, "in", h.backoff)
		default:
			return
		}
	}
	if time.Now().Before(h.restartAt) {
		return
	}
	c := h.command()
	if err := c.Start(); err != nil {
		h.backoff = serviceBackoff(h.backoff, 0)
		h.restartAt = time.Now().Add(h.backoff)
		h.log.Warn("the local hooks do not start", "error", err, "again in", h.backoff)
		return
	}
	h.cmd, h.done, h.started = c, make(chan error, 1), time.Now()
	go func(c *exec.Cmd, done chan error) { done <- c.Wait() }(c, h.done)
	h.log.Info("the local hooks started", "pid", c.Process.Pid)
}

// command is the child: root, and it ends with the service (S-297).
func (h *serviceHooks) command() *exec.Cmd {
	c := exec.Command(h.self, h.args...)
	c.Env, c.Dir = h.env, "/"
	c.Stdout, c.Stderr = childOutputs(h.out)
	c.SysProcAttr = serviceRootAttr()
	return c
}

// stop stops the hooks (SIGTERM, then SIGKILL after 10 seconds).
func (h *serviceHooks) stop() {
	if h == nil || h.cmd == nil {
		return
	}
	_ = h.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		_ = h.cmd.Process.Kill()
		<-h.done
	}
	h.cmd = nil
}

// serviceBackoff is the pause before the next start of the agent (S-104): it doubles up to 30 seconds, and starts
// again at 1 second when the agent ran for a minute or more (as the units: RestartSec, without a fixed count).
func serviceBackoff(prev, ran time.Duration) time.Duration {
	if prev == 0 || ran >= time.Minute {
		return time.Second
	}
	return min(2*prev, 30*time.Second)
}

// serviceCred is the credential of a system user with the primary group group and its supplementary groups
// (/etc/group), as systemd sets User= and Group=.
func serviceCred(name, group string) (*syscall.Credential, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("the user %s: %w (the package makes it)", name, err)
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return nil, fmt.Errorf("the group %s: %w", group, err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(g.Gid, 10, 32)
	c := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if n, err := strconv.ParseUint(id, 10, 32); err == nil {
			c.Groups = append(c.Groups, uint32(n))
		}
	}
	return c, nil
}

// serviceDir makes a directory of the service with its owner, group and mode. It refuses a symbolic link: the user
// magrathea owns the state directory, and root must not change another file through a link.
func serviceDir(path string, uid, gid uint32, mode os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", path)
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if err := os.Lchown(path, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// childOutputs are the stdout and the stderr of a child: out (the pipe of the log of macOS), or the output of the service.
func childOutputs(out *os.File) (*os.File, *os.File) {
	if out != nil {
		return out, out
	}
	return os.Stdout, os.Stderr
}

// serviceNebula is the Nebula child of the service.
type serviceNebula struct {
	self, dir, sock string
	args            []string // the arguments of magrathea nebula (serviceNebulaArgs)
	cred            *syscall.Credential
	env             []string
	key             []byte   // nebula-key for Nebula through a pipe (macOS); nil: none
	out             *os.File // the output of Nebula (macOS: the pipe of the log); nil: the output of the service
	log             *slog.Logger
	cmd             *exec.Cmd
	done            chan struct{}
	backoff         time.Time // no new start before this time (a Nebula that fails at once)
}

func (n *serviceNebula) running() bool {
	if n.done == nil {
		return false
	}
	select {
	case <-n.done:
		return false
	default:
		return true
	}
}

// serviceNebulaWanted tells whether Nebula runs: the configuration exists, and the device is not disconnected
// (ADR-0066) and not in "Forget network" (S-96: the marker forgotten; the agent waits for the stop).
func serviceNebulaWanted(dir string) bool {
	_, cerr := os.Stat(filepath.Join(dir, "current", "nebula.yml"))
	_, derr := os.Lstat(filepath.Join(dir, "disconnected"))
	_, ferr := os.Lstat(filepath.Join(dir, "forgotten"))
	return cerr == nil && derr != nil && ferr != nil
}

// ensure starts Nebula when serviceNebulaWanted, and stops it else.
func (n *serviceNebula) ensure() {
	want := serviceNebulaWanted(n.dir)
	switch {
	case !want && n.running():
		n.log.Info("nebula stops")
		n.stop()
	case want && !n.running() && time.Now().After(n.backoff):
		if err := n.start(); err != nil {
			n.log.Error("nebula", "error", err)
		}
		n.backoff = time.Now().Add(2 * time.Second) // as RestartSec=2 of the unit
	}
}

// serviceNebulaArgs returns the arguments of magrathea nebula and its environment (S-258, SR-2026-12-10): the
// firewall mode and -forward-other of the host admin, and the directory of the Nebula socket as the runtime directory
// (the status file of the firewall for the agent, as RUNTIME_DIRECTORY of the systemd unit).
func serviceNebulaArgs(dir, sock, firewall string, forwardOther bool) ([]string, []string) {
	args := append([]string{"nebula", "-config", filepath.Join(dir, "current", "nebula.yml")}, serviceNebulaFlags...)
	if firewall != "" {
		args = append(args, "-firewall", firewall)
	}
	if forwardOther {
		args = append(args, "-forward-other")
	}
	return args, []string{"RUNTIME_DIRECTORY=" + filepath.Dir(sock)}
}

func (n *serviceNebula) start() error {
	c := exec.Command(n.self, n.args...)
	c.Env, c.Dir = n.env, n.dir
	c.Stdout, c.Stderr = childOutputs(n.out)
	c.SysProcAttr = serviceAttr(n.cred, capNetAdmin)
	if n.key != nil {
		if err := keystore.PassKeys(c, n.key); err != nil {
			return err
		}
	}
	err := c.Start()
	for _, f := range c.ExtraFiles {
		f.Close()
	}
	if err != nil {
		return err
	}
	n.cmd, n.done = c, make(chan struct{})
	go func(done chan struct{}) { _ = c.Wait(); close(done) }(n.done)
	n.log.Info("nebula started", "pid", c.Process.Pid)
	return nil
}

// stop ends Nebula: SIGTERM, after 10 seconds SIGKILL; then it waits until the control socket does not answer.
func (n *serviceNebula) stop() {
	if !n.running() {
		return
	}
	_ = n.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-n.done:
	case <-time.After(10 * time.Second):
		_ = n.cmd.Process.Kill()
		<-n.done
	}
	for i := 0; i < 25; i++ {
		if _, err := nebulactl.New(n.sock, time.Second).Version(); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

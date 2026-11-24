//go:build linux

package main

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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/resolved"
	"github.com/scm2342/magrathea/internal/zone"
)

// capNetAdmin is CAP_NET_ADMIN (linux/capability.h).
const capNetAdmin = 12

// capNetBindService is CAP_NET_BIND_SERVICE: the stub resolver of the agent on port 53 (plans/21).
const capNetBindService = 10

// upUser is the user that called sudo: the owner of the state of `up` (question 75).
type upUser struct {
	name, home string
	cred       *syscall.Credential
}

func lookupUpUser() (*upUser, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root is necessary for the network interface: sudo magrathea up")
	}
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return nil, errors.New("start it with sudo as the user of this device (the state is in ~/.local/state/magrathea)")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("user %s: uid %s, gid %s", name, u.Uid, u.Gid)
	}
	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	if gids, err := u.GroupIds(); err == nil {
		for _, g := range gids {
			if n, err := strconv.ParseUint(g, 10, 32); err == nil {
				cred.Groups = append(cred.Groups, uint32(n))
			}
		}
	}
	return &upUser{name: name, home: u.HomeDir, cred: cred}, nil
}

// upPaths are the files of `up` in the state directory.
type upPaths struct{ dir, run, nebulaSock, agentSock, upPid, agentPid, nebulaPid, nebulaLog, config string }

func newUpPaths(home string) upPaths {
	dir := filepath.Join(home, upStateDir)
	run := filepath.Join(dir, "run")
	return upPaths{dir: dir, run: run, nebulaSock: filepath.Join(run, "nebula.sock"),
		agentSock: filepath.Join(run, "agent.sock"), upPid: filepath.Join(run, "up.pid"),
		agentPid: filepath.Join(run, "agent.pid"), nebulaPid: filepath.Join(run, "nebula.pid"),
		nebulaLog: filepath.Join(dir, "nebula.log"), config: filepath.Join(dir, "current", "nebula.yml")}
}

// mkdirAs makes dir and its missing parents, owned by the user.
func mkdirAs(dir string, mode os.FileMode, cred *syscall.Credential) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := mkdirAs(filepath.Dir(dir), 0o755, cred); err != nil {
		return err
	}
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return os.Lchown(dir, int(cred.Uid), int(cred.Gid))
}

func readPid(file string) int {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

// alive reports whether the process in the pid file runs.
func alive(file string) (int, bool) {
	pid := readPid(file)
	if pid <= 0 {
		return 0, false
	}
	err := syscall.Kill(pid, 0)
	return pid, err == nil || errors.Is(err, syscall.EPERM)
}

func writePid(file string, pid int, cred *syscall.Credential) error {
	if err := os.WriteFile(file, []byte(strconv.Itoa(pid)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Chown(file, int(cred.Uid), int(cred.Gid))
}

// systemdActive reports whether the units of the systemd installation run (question 74: one mode per host).
func systemdActive() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	for _, u := range []string{"magrathea-nebula.service", "magrathea-agent.service"} {
		if exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil {
			return true
		}
	}
	return false
}

// upMain runs the end-user mode (questions 74–76): join if necessary, Nebula as a child process with only
// CAP_NET_ADMIN, the agent in the foreground, both as the calling user. Ctrl-C, SIGTERM and `magrathea down` stop
// both; a crash of the agent does not stop Nebula.
func upMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name of this device at the first join (default: the host name)")
	yes := fs.Bool("yes", false, "confirm the network without a question (only for automation)")
	tun := fs.String("tun-dev", "mg0", "TUN device of Nebula")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: sudo magrathea up [-name <device>] [-yes] [<join file | MGJ1 text>]")
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil)).With("component", "up")
	fail := func(err error) int {
		fmt.Fprintf(stderr, "magrathea up: %v\n", err)
		return 1
	}
	u, err := lookupUpUser()
	if err != nil {
		return fail(err)
	}
	p := newUpPaths(u.home)
	if systemdActive() {
		return fail(errors.New("the systemd units of Magrathea run on this host; use them, or stop them first"))
	}
	if err := mkdirAs(p.run, 0o700, u.cred); err != nil {
		return fail(err)
	}
	if pid, ok := alive(p.upPid); ok {
		return fail(fmt.Errorf("already running (pid %d); stop it with: magrathea down", pid))
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	env := []string{"HOME=" + u.home, "USER=" + u.name, "LOGNAME=" + u.name, "PATH=" + os.Getenv("PATH")}
	asUser := func(args ...string) *exec.Cmd {
		c := exec.Command(self, args...)
		c.Env = env
		c.Dir = u.home
		c.SysProcAttr = &syscall.SysProcAttr{Credential: u.cred}
		return c
	}
	_, enrolled := os.Stat(filepath.Join(p.dir, "agent.json"))
	if fs.NArg() == 1 {
		if enrolled == nil {
			return fail(fmt.Errorf("this device is already enrolled (%s); start it with: sudo magrathea up", p.dir))
		}
		// Root reads the join file; the join runs as the user.
		text := fs.Arg(0)
		if !strings.HasPrefix(text, "MGJ1:") && !strings.HasPrefix(text, "https://") {
			b, err := os.ReadFile(text)
			if err != nil {
				return fail(err)
			}
			text = strings.TrimSpace(string(b))
		}
		jargs := []string{"join", "-dir", p.dir, "-nebula-socket", p.nebulaSock, "-tun-dev", *tun}
		if *name != "" {
			jargs = append(jargs, "-name", *name)
		}
		if *yes {
			jargs = append(jargs, "-yes")
		}
		j := asUser(append(jargs, text)...)
		j.Stdin, j.Stdout, j.Stderr = stdin, stdout, stderr
		if err := j.Run(); err != nil {
			return fail(fmt.Errorf("join: %w", err))
		}
	} else if enrolled != nil {
		return fail(errors.New("this device is not enrolled yet: sudo magrathea up <join file | MGJ1 text>"))
	}
	if err := writePid(p.upPid, os.Getpid(), u.cred); err != nil {
		return fail(err)
	}
	defer os.Remove(p.upPid)

	n := &upNebula{p: p, self: self, cred: u.cred, env: env, log: log}
	if err := n.ensure(); err != nil {
		return fail(err)
	}
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)

	startAgent := func() (*exec.Cmd, chan error, error) {
		a := asUser("agent", "-dir", p.dir, "-nebula-socket", p.nebulaSock, "-tun-dev", *tun, "-socket", p.agentSock,
			"-log-format", "text")
		a.Stdout, a.Stderr = stdout, stderr
		// The agent stops when `up` dies; Nebula does not (it is in its own session).
		a.SysProcAttr.Pdeathsig = syscall.SIGTERM
		// Only this capability: the stub resolver on the overlay addresses, port 53 (question 87).
		a.SysProcAttr.AmbientCaps = []uintptr{capNetBindService}
		if err := a.Start(); err != nil {
			return nil, nil, err
		}
		_ = writePid(p.agentPid, a.Process.Pid, u.cred)
		done := make(chan error, 1)
		go func() { done <- a.Wait() }()
		return a, done, nil
	}
	agentCmd, agentDone, err := startAgent()
	if err != nil {
		n.stop()
		return fail(err)
	}
	// The overlay DNS (plans/21, question 86): root sets the link DNS of systemd-resolved from dns.json of the
	// current generation. zone.Parse checks the file strictly; resolvectl runs without a shell.
	dnsCtx, dnsStop := context.WithCancel(context.Background())
	defer dnsStop()
	go (&resolved.Keeper{Path: filepath.Join(p.dir, "current", zone.FileName), Log: log}).Run(dnsCtx)
	fmt.Fprintf(stdout, "Magrathea is up (state %s). Stop it with Ctrl-C or: magrathea down\n", p.dir)
	backoff := time.Second
	health := time.NewTicker(5 * time.Second)
	defer health.Stop()
	for {
		select {
		case <-sigs:
			// Ctrl-C (also delivered to the agent) or SIGTERM: stop both (question 76).
			_ = agentCmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-agentDone:
			case <-time.After(10 * time.Second):
				_ = agentCmd.Process.Kill()
				<-agentDone
			}
			os.Remove(p.agentPid)
			n.stop()
			fmt.Fprintln(stdout, "Magrathea is down.")
			return 0
		case err := <-agentDone:
			os.Remove(p.agentPid)
			if err == nil {
				// The agent stopped normally (magrathea down as the user): stop Nebula too.
				n.stop()
				fmt.Fprintln(stdout, "Magrathea is down.")
				return 0
			}
			// A crash: Nebula continues; start the agent again.
			log.Error("the agent stopped; Nebula continues; the agent starts again", "error", err, "in", backoff)
			time.Sleep(backoff)
			backoff = min(2*backoff, 30*time.Second)
			if agentCmd, agentDone, err = startAgent(); err != nil {
				log.Error("agent", "error", err)
				n.stop()
				return 1
			}
		case <-health.C:
			if err := n.ensure(); err != nil {
				log.Error("nebula", "error", err)
			}
		}
	}
}

// upNebula supervises Nebula: a child process in its own session, or a re-adopted process of an earlier `up`
// (ADR-0009, spike re-adopt).
type upNebula struct {
	p    upPaths
	self string
	cred *syscall.Credential
	env  []string
	log  *slog.Logger
	done chan struct{} // closed when our child exits; nil for a re-adopted Nebula

	adopted bool
}

func (n *upNebula) answers() bool {
	_, err := nebulactl.New(n.p.nebulaSock, 2*time.Second).Version()
	return err == nil
}

// ensure starts Nebula if it does not answer on its control socket.
func (n *upNebula) ensure() error {
	if n.answers() {
		if n.done == nil && !n.adopted {
			pid, _ := alive(n.p.nebulaPid)
			n.log.Info("nebula re-adopted", "pid", pid)
			n.adopted = true
		}
		return nil
	}
	n.adopted = false
	if n.done != nil {
		select {
		case <-n.done:
		default:
			// Our child runs but does not answer (yet): wait for the next check.
			return nil
		}
	}
	logf, err := os.OpenFile(n.p.nebulaLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer logf.Close()
	_ = logf.Chown(int(n.cred.Uid), int(n.cred.Gid))
	// The root parent sets systemd-resolved (question 86): Nebula runs as the user, without the polkit rule.
	c := exec.Command(n.self, "nebula", "-config", n.p.config, "-resolved=false")
	c.Env, c.Dir = n.env, n.p.dir
	// The output goes to a file, never through a pipe of this process (ADR-0009).
	c.Stdout, c.Stderr = logf, logf
	c.SysProcAttr = &syscall.SysProcAttr{Credential: n.cred, Setsid: true, AmbientCaps: []uintptr{capNetAdmin}}
	if err := c.Start(); err != nil {
		return err
	}
	_ = writePid(n.p.nebulaPid, c.Process.Pid, n.cred)
	n.done = make(chan struct{})
	go func(done chan struct{}) { _ = c.Wait(); close(done) }(n.done)
	n.log.Info("nebula started", "pid", c.Process.Pid, "log", n.p.nebulaLog)
	for i := 0; i < 50; i++ {
		if n.answers() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("nebula does not answer on %s; refer to %s", n.p.nebulaSock, n.p.nebulaLog)
}

// stop ends Nebula (our child or the re-adopted process).
func (n *upNebula) stop() {
	defer os.Remove(n.p.nebulaPid)
	pid, ok := alive(n.p.nebulaPid)
	if !ok {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if n.done != nil {
			select {
			case <-n.done:
				return
			default:
			}
		} else if _, ok := alive(n.p.nebulaPid); !ok {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// downMain stops `up` (question 76). As the user: the agent stops, and `up` then stops Nebula. As root: `up`
// stops both. Without `up` (for example, after a crash of `up`), it stops a remaining Nebula.
func downMain(_ []string, stdout, stderr io.Writer) int {
	home := ""
	if os.Geteuid() == 0 {
		home = upHomeOfCaller()
	} else {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		fmt.Fprintln(stderr, "magrathea down: no user (run it as the user of `up`, or with sudo)")
		return 1
	}
	p := newUpPaths(home)
	wait := func(file string) {
		for i := 0; i < 75; i++ {
			if _, ok := alive(file); !ok {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	if pid, ok := alive(p.upPid); ok {
		target := pid
		if os.Geteuid() != 0 {
			if apid, ok := alive(p.agentPid); ok {
				target = apid
			}
		}
		if err := syscall.Kill(target, syscall.SIGTERM); err != nil {
			fmt.Fprintf(stderr, "magrathea down: %v\n", err)
			return 1
		}
		wait(p.upPid)
		fmt.Fprintln(stdout, "Magrathea is down.")
		return 0
	}
	if pid, ok := alive(p.nebulaPid); ok {
		_ = syscall.Kill(pid, syscall.SIGTERM)
		wait(p.nebulaPid)
		os.Remove(p.nebulaPid)
		fmt.Fprintln(stdout, "Nebula stopped.")
		return 0
	}
	fmt.Fprintln(stdout, "Magrathea is not running.")
	return 0
}

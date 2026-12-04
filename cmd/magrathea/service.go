//go:build linux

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
	"slices"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/scm2342/magrathea/internal/nebulactl"
)

// serviceMain runs `magrathea service` (release 0.34, plan 42 §2.4, question 310): a device without systemd (Alpine
// with OpenRC). Root supervises the two processes of the systemd units with the same users and capabilities: the agent
// as the user magrathea (only CAP_NET_BIND_SERVICE), Nebula as magrathea-nebula with the group magrathea (only
// CAP_NET_ADMIN). Nebula runs while the configuration exists and the file disconnected does not (the switch of
// ADR-0066: the agent writes the file and waits for the control socket). A crash of the agent does not stop Nebula
// (ADR-0009). The output of both goes to the output of the service, not through a pipe.
func serviceMain(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", "/var/lib/magrathea", "the state `dir`ectory of the device")
	tun := fs.String("tun-dev", "mg0", "TUN device of Nebula")
	nebulaSock := fs.String("nebula-socket", "/run/magrathea/nebula.sock", "the control socket of Nebula")
	agentSock := fs.String("socket", "/run/magrathea-agent/agent.sock", "the agent socket for local frontends")
	joinFile := fs.String("join-file", "/etc/magrathea/join.mgjoin", "the join `file` of a declarative join (magrathea agent -join-file)")
	metrics := fs.String("metrics-listen", "127.0.0.1:9465", "address of /metrics, /healthz and /readyz of the agent (empty: none)")
	return func() int {
		log := slog.New(slog.NewTextHandler(stderr, nil)).With("component", "service")
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea service: %v\n", err)
			return 1
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea service [-dir /var/lib/magrathea] (root; for a host without systemd)")
			return 2
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary (the service of OpenRC starts it)"))
		}
		if systemdActive() {
			return fail(errors.New("the systemd units of Magrathea run on this host; use them, or stop them first"))
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		agentUser, err := serviceCred("magrathea", "magrathea")
		if err != nil {
			return fail(err)
		}
		nebulaUser, err := serviceCred("magrathea-nebula", "magrathea")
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
			{filepath.Dir(*agentSock), agentUser.Uid, agentUser.Gid, 0o755},
		} {
			if err := serviceDir(d.path, d.uid, d.gid, d.mode); err != nil {
				return fail(err)
			}
		}
		// Without udev or systemd, nothing makes the TUN device (Alpine): root makes it for Nebula.
		if err := serviceTun(); err != nil {
			return fail(err)
		}
		// S-100: the restrictions of the units that a process can set itself; the children inherit them.
		if err := serviceHarden(); err != nil {
			return fail(err)
		}
		env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + *dir}
		startAgent := func() (*exec.Cmd, chan error, error) {
			c := exec.Command(self, "agent", "-dir", *dir, "-nebula-socket", *nebulaSock, "-nebula-socket-group", "magrathea",
				"-tun-dev", *tun, "-socket", *agentSock, "-socket-group", "magrathea-users", "-settings-group",
				"magrathea-settings", "-nebula-supervised", "-metrics-listen", *metrics, "-join-file", *joinFile)
			c.Env, c.Dir = env, *dir
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			c.SysProcAttr = &syscall.SysProcAttr{Credential: agentUser, AmbientCaps: []uintptr{capNetBindService},
				Pdeathsig: syscall.SIGTERM}
			if err := c.Start(); err != nil {
				return nil, nil, err
			}
			done := make(chan error, 1)
			go func() { done <- c.Wait() }()
			return c, done, nil
		}
		n := &serviceNebula{self: self, dir: *dir, sock: *nebulaSock, cred: nebulaUser, env: env, log: log}
		sigs := make(chan os.Signal, 2)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigs)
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
				if agentCmd == nil && !time.Now().Before(restartAt) {
					if agentCmd, agentDone, err = startAgent(); err != nil {
						n.stop()
						return fail(err)
					}
					started = time.Now()
				}
			}
		}
	}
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

// serviceTun makes /dev/net/tun when it does not exist: the module tun, else the device node (character device 10:200,
// mode 0666, as the kernel makes it). Nebula runs without root and can not make it.
func serviceTun() error {
	const tun = "/dev/net/tun"
	if _, err := os.Stat(tun); err == nil {
		return nil
	}
	_ = exec.Command("modprobe", "tun").Run()
	if _, err := os.Stat(tun); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(tun), 0o755); err != nil {
		return err
	}
	if err := syscall.Mknod(tun, syscall.S_IFCHR|0o666, 10<<8|200); err != nil {
		return fmt.Errorf("make %s: %w", tun, err)
	}
	return os.Chmod(tun, 0o666)
}

// serviceNebula is the Nebula child of the service.
type serviceNebula struct {
	self, dir, sock string
	cred            *syscall.Credential
	env             []string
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

// serviceKeepCaps are the capabilities that stay in the bounding set of the supervisor after its setup (S-100): it
// starts the children as other users (SETUID, SETGID), gives them CAP_NET_BIND_SERVICE and CAP_NET_ADMIN, signals
// them (KILL), and reads the files of the agent (DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, CHOWN). The children get
// only their ambient capability; no_new_privs stops each other way to more.
var serviceKeepCaps = []uintptr{unix.CAP_CHOWN, unix.CAP_DAC_OVERRIDE, unix.CAP_DAC_READ_SEARCH, unix.CAP_FOWNER,
	unix.CAP_KILL, unix.CAP_SETGID, unix.CAP_SETUID, capNetBindService, capNetAdmin}

// serviceHarden sets, after the setup, what the units have and a process can set itself (S-100, question 316): umask
// 0027 (UMask=0027), no_new_privs (NoNewPrivileges=yes) and the bounding set of serviceKeepCaps, on each thread (they
// are attributes of a thread; the children inherit them). The read-only system and the system call filter of the
// units are the accepted limit of Alpine (plan 42 §2.4).
func serviceHarden() error {
	syscall.Umask(0o027)
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if slices.Contains(serviceKeepCaps, c) {
			continue
		}
		if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); e != 0 &&
			e != syscall.EINVAL { // EINVAL: the kernel does not know the capability
			return fmt.Errorf("the bounding set (capability %d): %w", c, e)
		}
	}
	return nil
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

func (n *serviceNebula) start() error {
	// Without systemd-resolved integration of the root parent: Nebula does not set the link DNS (Alpine).
	c := exec.Command(n.self, "nebula", "-config", filepath.Join(n.dir, "current", "nebula.yml"), "-resolved=false")
	c.Env, c.Dir = n.env, n.dir
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Credential: n.cred, AmbientCaps: []uintptr{capNetAdmin}, Pdeathsig: syscall.SIGTERM}
	if err := c.Start(); err != nil {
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

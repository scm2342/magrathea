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

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/resolved"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
	"golang.org/x/term"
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

// dir opens the home directory of the user for the file operations of root (F25).
func (u *upUser) dir() (*userDir, error) {
	return openUserDir(u.home, int(u.cred.Uid), int(u.cred.Gid))
}

// rel is the path of a file of upPaths below the home directory.
func (p upPaths) rel(abs string) string { return strings.TrimPrefix(abs, p.home+"/") }

// upPaths are the files of `up` in the state directory.
type upPaths struct {
	home, dir, run, nebulaSock, agentSock, upPid, agentPid, nebulaPid, nebulaLog, config string
}

func newUpPaths(home string) upPaths {
	dir := filepath.Join(home, upStateDir)
	run := filepath.Join(dir, "run")
	return upPaths{home: filepath.Clean(home), dir: dir, run: run, nebulaSock: filepath.Join(run, "nebula.sock"),
		agentSock: filepath.Join(run, "agent.sock"), upPid: filepath.Join(run, "up.pid"),
		agentPid: filepath.Join(run, "agent.pid"), nebulaPid: filepath.Join(run, "nebula.pid"),
		nebulaLog: filepath.Join(dir, "nebula.log"), config: filepath.Join(dir, "current", "nebula.yml")}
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

// readJoinFile reads a join file as root: at most 64 KiB, and only a join text that parses. The error never has the
// content.
func readJoinFile(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", fmt.Errorf("join file %s: %w", name, err)
	}
	text := strings.TrimSpace(string(b))
	if _, err := joindesc.Parse(text); err != nil {
		return "", fmt.Errorf("%s is not a join file", name)
	}
	return text, nil
}

// systemdActive reports whether the units of the systemd installation run (question 74: one mode per host).
func systemdActive() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	if exec.Command("systemctl", "is-active", "--quiet", "magrathea-nebula.service").Run() == nil {
		return true
	}
	// Plan 40 (ADR-0065): the agent unit also runs before the join (the mode "not joined"); only an agent with the
	// state of a join is a device of the installation.
	if exec.Command("systemctl", "is-active", "--quiet", "magrathea-agent.service").Run() == nil {
		if _, err := os.Stat(systemdAgentState); err == nil {
			return true
		}
	}
	return false
}

// systemdAgentState is the state of a join of the systemd installation (contrib/systemd, the default of the NixOS
// module).
const systemdAgentState = "/var/lib/magrathea/agent.json"

// upMain runs the end-user mode (questions 74–76): join if necessary, Nebula as a child process with only
// CAP_NET_ADMIN, the agent in the foreground, both as the calling user. Ctrl-C, SIGTERM and `magrathea down` stop
// both; a crash of the agent does not stop Nebula.
func upMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	name := fs.String("name", "", "name of this device at the first join (default: the host name)")
	yes := fs.Bool("yes", false, "confirm the network without a question (only for automation)")
	tun := fs.String("tun-dev", "mg0", "TUN device of Nebula")
	idp := fs.String("idp", "", "a join file without a token: log in at this IdP (default: the IdP of the file)")
	device := fs.Bool("device", false, "without a token: the device grant (a code to type in a browser on another device)")
	noBrowser := fs.Bool("no-browser", false, "without a token: only print the link of the IdP")
	web := fs.Bool("web", false, "without a token: a link for a browser on any device, through the edge")
	request := fs.Bool("request", false, "without a token: an access request; your admin decides")
	claimName := fs.String("claim-name", "", "-request: your name for your admin (not verified)")
	claimEmail := fs.String("claim-email", "", "-request: your e-mail address for your admin (not verified)")
	return func() int {
		if fs.NArg() > 1 {
			fmt.Fprintln(stderr, "usage: sudo magrathea up [-name <device>] [-yes] [-idp <name>] [-device] [-web] [-no-browser] "+
				"[-request [-claim-name <text>] [-claim-email <text>]] [<join file | MGJ1 text | domain[/network]> | - (stdin)]")
			return 2
		}
		log := slog.New(slog.NewTextHandler(stderr, nil)).With("component", "up")
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea up: %v\n", err)
			return exitCode(err)
		}
		u, err := lookupUpUser()
		if err != nil {
			return fail(err)
		}
		p := newUpPaths(u.home)
		if systemdActive() {
			return fail(errors.New("the systemd units of Magrathea run on this host; use them, or stop them first"))
		}
		// The files of root in the directory of the user: without symbolic links, by the file descriptor (F25).
		d, err := u.dir()
		if err != nil {
			return fail(err)
		}
		defer d.close()
		if err := d.mkdirAll(p.rel(p.dir), 0o755); err != nil {
			return fail(err)
		}
		if err := d.mkdirAll(p.rel(p.run), 0o700); err != nil {
			return fail(err)
		}
		if pid, ok := d.alive(p.rel(p.upPid)); ok {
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
			// Root reads the join file (it can be a file of root); the join runs as the user. The user gets only a valid
			// join text, never other content of a file (F25: a symbolic link of the user to a secret file of root).
			text := fs.Arg(0)
			if text == "-" { // S-19: the join text from stdin, not in the list of the processes
				if text, err = readJoinLine(oneByte{stdin}); err != nil {
					return fail(fmt.Errorf("the join text from stdin: %w", err))
				}
			}
			if _, ferr := os.Stat(text); !strings.HasPrefix(text, "MGJ1:") && !strings.HasPrefix(text, "https://") &&
				!(ferr != nil && agent.IsDomain(text)) { // a domain: the join of the user discovers it (plan 32 §5.1)
				if text, err = readJoinFile(text); err != nil {
					return fail(err)
				}
			}
			jargs := []string{"join", "-dir", p.dir, "-nebula-socket", p.nebulaSock, "-tun-dev", *tun}
			if *name != "" {
				jargs = append(jargs, "-name", *name)
			}
			if *yes {
				jargs = append(jargs, "-yes")
			}
			if *idp != "" {
				jargs = append(jargs, "-idp", *idp)
			}
			if *device {
				jargs = append(jargs, "-device")
			}
			if *noBrowser {
				jargs = append(jargs, "-no-browser")
			}
			if *web {
				jargs = append(jargs, "-web")
			}
			if *request {
				jargs = append(jargs, "-request", "-claim-name", *claimName, "-claim-email", *claimEmail)
			}
			// The text goes to the join through a pipe (descriptor 3), not as an argument (S-19).
			r, w, err := os.Pipe()
			if err != nil {
				return fail(err)
			}
			j := asUser(append(jargs, "-join-fd", "3")...)
			j.Stdin, j.Stdout, j.Stderr = stdin, stdout, stderr
			j.ExtraFiles = []*os.File{r}
			if err := j.Start(); err != nil {
				r.Close()
				w.Close()
				return fail(fmt.Errorf("join: %w", err))
			}
			r.Close()
			_, _ = io.WriteString(w, text)
			w.Close()
			if err := j.Wait(); err != nil {
				return fail(fmt.Errorf("join: %w", err))
			}
		} else if enrolled != nil {
			// Plan 40 (ADR-0065): without a state, on a terminal, the guided onboarding of the join of the user (the
			// right to join is the sudo of this user); else the usage.
			f, ok := stdin.(*os.File)
			if !ok || !term.IsTerminal(int(f.Fd())) {
				return fail(errors.New("this device is not joined yet: sudo magrathea up <join file | MGJ1 text | domain>"))
			}
			jargs := []string{"join", "-dir", p.dir, "-nebula-socket", p.nebulaSock, "-tun-dev", *tun}
			if *name != "" {
				jargs = append(jargs, "-name", *name)
			}
			if *noBrowser {
				jargs = append(jargs, "-no-browser")
			}
			j := asUser(jargs...)
			j.Stdin, j.Stdout, j.Stderr = stdin, stdout, stderr
			if err := j.Run(); err != nil {
				return fail(fmt.Errorf("join: %w", err))
			}
		}
		if err := d.writePid(p.rel(p.upPid), os.Getpid()); err != nil {
			return fail(err)
		}
		defer func() { _ = d.remove(p.rel(p.upPid)) }()

		// The size limit of nebula.log (S-573): the check at each supervision of Nebula; the compression stops before
		// the directory closes (this defer runs before d.close).
		rot := newLogRotator(d, p.rel(p.nebulaLog), log)
		defer rot.stop()
		rot.check()
		n := &upNebula{p: p, d: d, self: self, cred: u.cred, env: env, log: log, out: stderr}
		if !n.disconnected() && n.certEnded(time.Now()) {
			// The device was off for longer than its certificate. Nebula refuses this certificate, so only the agent
			// can help: it takes the bootstrap certificate at its start, and the next check starts Nebula.
			fmt.Fprintln(stdout, "The certificate of this device has ended. The agent gets a new one, then Nebula starts.")
		} else if err := n.ensure(); err != nil {
			return fail(err)
		}
		sigs := make(chan os.Signal, 2)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigs)

		startAgent := func() (*exec.Cmd, chan error, error) {
			a := asUser("agent", "-dir", p.dir, "-nebula-socket", p.nebulaSock, "-tun-dev", *tun, "-socket", p.agentSock,
				"-log-format", "text", "-nebula-pid", p.nebulaPid)
			a.Stdout, a.Stderr = stdout, stderr
			// The agent stops when `up` dies; Nebula does not (it is in its own session).
			a.SysProcAttr.Pdeathsig = syscall.SIGTERM
			// Only this capability: the stub resolver on the overlay addresses, port 53 (question 87).
			a.SysProcAttr.AmbientCaps = []uintptr{capNetBindService}
			if err := a.Start(); err != nil {
				return nil, nil, err
			}
			_ = d.writePid(p.rel(p.agentPid), a.Process.Pid)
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
		go (&resolved.Keeper{Path: filepath.Join(p.dir, "current", zone.FileName), Log: log, Read: func() ([]byte, error) {
			return d.readBeneath(p.rel(p.dir), filepath.Join("current", zone.FileName), 1<<20)
		}}).Run(dnsCtx)
		fmt.Fprintf(stdout, "Magrathea is up (state %s). Stop it with Ctrl-C or: magrathea down\n", p.dir)
		if n.disconnected() {
			fmt.Fprintln(stdout, "The device is disconnected: Nebula starts after: magrathea connect")
		}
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
				_ = d.remove(p.rel(p.agentPid))
				n.stop()
				fmt.Fprintln(stdout, "Magrathea is down.")
				return 0
			case err := <-agentDone:
				_ = d.remove(p.rel(p.agentPid))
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
				rot.check()
				if err := n.ensure(); err != nil {
					log.Error("nebula", "error", err)
				}
			}
		}
	}
}

// upNebula supervises Nebula: a child process in its own session, or a re-adopted process of an earlier `up`
// (ADR-0009, spike re-adopt).
type upNebula struct {
	p    upPaths
	d    *userDir
	cmd  *exec.Cmd // our child; nil for a re-adopted Nebula
	self string
	cred *syscall.Credential
	env  []string
	log  *slog.Logger
	out  io.Writer     // the terminal of up: the new lines of the log after a failed start
	done chan struct{} // closed when our child exits; nil for a re-adopted Nebula

	adopted bool
	printed bool // the lines of the current series of failed starts are printed
}

func (n *upNebula) answers() bool {
	_, err := nebulactl.New(n.p.nebulaSock, 2*time.Second).Version()
	return err == nil
}

// disconnected tells whether the user disconnected the device (the file disconnected of the agent; ADR-0066).
func (n *upNebula) disconnected() bool {
	_, err := n.d.readBeneath(n.p.rel(n.p.dir), "disconnected", 4096)
	return err == nil
}

// certEnded tells whether the certificate of the current generation ended before now.
func (n *upNebula) certEnded(now time.Time) bool {
	b, err := n.d.readBeneath(n.p.rel(n.p.dir), filepath.Join("current", "host.crt"), 1<<20)
	if err != nil {
		return false
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(b)
	return err == nil && now.After(c.NotAfter())
}

// ensure starts Nebula if it does not answer on its control socket. While the device is disconnected, it does not
// start Nebula, and it stops a Nebula that runs (ADR-0066).
func (n *upNebula) ensure() error {
	if n.disconnected() {
		if _, alive := n.d.alive(n.p.rel(n.p.nebulaPid)); alive || n.answers() {
			n.log.Info("disconnected by the user: nebula stops")
			n.stop()
		}
		return nil
	}
	if n.answers() {
		n.printed = false
		if n.done == nil && !n.adopted {
			pid, _ := n.d.alive(n.p.rel(n.p.nebulaPid))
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
	logf, err := n.d.openLog(n.p.rel(n.p.nebulaLog))
	if err != nil {
		return err
	}
	defer func() { _ = logf.Close() }()
	var from int64 // the size before the start: only the new lines after a failure
	if st, err := logf.Stat(); err == nil {
		from = st.Size()
	}
	// The root parent sets systemd-resolved (question 86): Nebula runs as the user, without the polkit rule.
	c := exec.Command(n.self, "nebula", "-config", n.p.config, "-resolved=false")
	c.Env, c.Dir = n.env, n.p.dir
	// The output goes to a file, never through a pipe of this process (ADR-0009).
	c.Stdout, c.Stderr = logf, logf
	c.SysProcAttr = &syscall.SysProcAttr{Credential: n.cred, Setsid: true, AmbientCaps: []uintptr{capNetAdmin}}
	if err := c.Start(); err != nil {
		return err
	}
	_ = n.d.writePid(n.p.rel(n.p.nebulaPid), c.Process.Pid)
	n.cmd = c
	n.done = make(chan struct{})
	go func(done chan struct{}) { _ = c.Wait(); close(done) }(n.done)
	n.log.Info("nebula started", "pid", c.Process.Pid, "log", n.p.nebulaLog)
wait:
	for i := 0; i < 50; i++ {
		if n.answers() {
			n.printed = false
			return nil
		}
		select {
		case <-n.done: // Nebula ended: it does not answer
			break wait
		case <-time.After(200 * time.Millisecond):
		}
	}
	n.printNewLines(from)
	return fmt.Errorf("nebula does not answer on %s; refer to %s", n.p.nebulaSock, n.p.nebulaLog)
}

// printNewLines prints the lines that Nebula wrote after the offset from, once for each series of failed starts.
func (n *upNebula) printNewLines(from int64) {
	if n.printed || n.out == nil {
		return
	}
	n.printed = true
	lines := n.d.newLogLines(n.p.rel(n.p.nebulaLog), from)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(n.out, "Nebula did not start. Its last lines in %s:\n", n.p.nebulaLog)
	for _, l := range lines {
		fmt.Fprintf(n.out, "  nebula.log: %s\n", l)
	}
}

// stop ends Nebula (our child or the re-adopted process).
func (n *upNebula) stop() {
	pidFile := n.p.rel(n.p.nebulaPid)
	defer func() { _ = n.d.remove(pidFile) }()
	// Our child by its process; a re-adopted Nebula by the pid file of the user, only a process of the user (F25).
	signal := func(sig syscall.Signal) {
		if n.cmd != nil && n.done != nil {
			_ = n.cmd.Process.Signal(sig)
			return
		}
		if pid, ok := n.d.alive(pidFile); ok {
			if err := signalUserProcess(pid, int(n.cred.Uid), sig); err != nil {
				n.log.Warn("nebula not stopped", "error", err)
			}
		}
	}
	if _, ok := n.d.alive(pidFile); !ok && n.cmd == nil {
		return
	}
	signal(syscall.SIGTERM)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if n.done != nil {
			select {
			case <-n.done:
				return
			default:
			}
		} else if _, ok := n.d.alive(pidFile); !ok {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	signal(syscall.SIGKILL)
}

// downMain stops `up` (question 76). As the user: the agent stops, and `up` then stops Nebula. As root: `up`
// stops both. Without `up` (for example, after a crash of `up`), it stops a remaining Nebula. With -purge, it then
// deletes the state of `up` (question 156).
func downMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	purge := fs.Bool("purge", false, "then delete the state of magrathea up: the keys and the certificates of this device (after a question)")
	yes := fs.Bool("yes", false, "with -purge: no question")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea down: %v\n", err)
			return exitCode(err)
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea down [-purge [-yes]]")
			return 2
		}
		root := os.Geteuid() == 0
		var home string
		var uid, gid int
		if root {
			u, err := lookupUpUser()
			if err != nil {
				return fail(errors.New("no user (run it as the user of `up`, or with sudo)"))
			}
			home, uid, gid = u.home, int(u.cred.Uid), int(u.cred.Gid)
		} else {
			home, uid, gid = os.Getenv("HOME"), os.Getuid(), os.Getgid()
			if h, err := os.UserHomeDir(); err == nil {
				home = h
			}
		}
		if home == "" {
			return fail(errors.New("no user (run it as the user of `up`, or with sudo)"))
		}
		p := newUpPaths(home)
		// Root reads the pid files of the user without symbolic links, and signals only `up` or a process of the user
		// (F25).
		d, err := openUserDir(p.home, uid, gid)
		if err != nil {
			return fail(err)
		}
		defer d.close()
		if *purge && !*yes {
			fmt.Fprintf(x.stderr, "This deletes %s: the keys and the certificates of this device. The device stays in the\n"+
				"network until an admin revokes it. Delete it? [y/N] ", p.dir)
			line, _ := askLine(x.stdin)
			if !isYes(line) {
				fmt.Fprintln(x.stderr, "Not confirmed; nothing changed (-yes deletes without a question).")
				return 1
			}
		}
		wait := func(file string) {
			for i := 0; i < 75; i++ {
				if _, ok := d.alive(file); !ok {
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
		upPid, agentPid, nebulaPid := p.rel(p.upPid), p.rel(p.agentPid), p.rel(p.nebulaPid)
		if pid, ok := d.alive(upPid); ok {
			var err error
			if root {
				err = signalUpProcess(pid, syscall.SIGTERM)
			} else if apid, ok := d.alive(agentPid); ok {
				err = syscall.Kill(apid, syscall.SIGTERM)
			} else {
				err = syscall.Kill(pid, syscall.SIGTERM)
			}
			if err != nil {
				return fail(err)
			}
			wait(upPid)
			fmt.Fprintln(stdout, "Magrathea is down.")
		} else if pid, ok := d.alive(nebulaPid); ok {
			if err := signalUserProcess(pid, uid, syscall.SIGTERM); err != nil {
				return fail(err)
			}
			wait(nebulaPid)
			_ = d.remove(nebulaPid)
			fmt.Fprintln(stdout, "Nebula stopped.")
		} else {
			fmt.Fprintln(stdout, "Magrathea is not running.")
		}
		if !*purge {
			return 0
		}
		for _, f := range []string{upPid, agentPid, nebulaPid} {
			if pid, ok := d.alive(f); ok {
				return fail(fmt.Errorf("process %d (%s) still runs; nothing deleted", pid, f))
			}
		}
		if err := d.removeAll(p.rel(p.dir)); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Deleted %s. An admin revokes the device in the network: magrathea admin device revoke <name>\n", p.dir)
		return 0
	}
}

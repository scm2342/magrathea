//go:build openbsd || freebsd

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
)

// serverService runs `magrathea service -server` (plan 57 §4.2): the root supervisor of a server node on OpenBSD and
// FreeBSD, with the users, the folders and the conditions of the systemd units of Linux (contrib/systemd). The
// signer and the server run when the node has its node.json; the Nebula of the node when it has a
// configuration (the path units of Linux). The service writes its own log (bsdServerLog) and rotates it.
func serverService(x cmdIO, metrics, firewall string, forwardOther bool) int {
	p := bsdServerPaths
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea service: %v\n", err)
		return exitCode(err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	signerUser, err := serviceCred(bsdSignerUser, bsdSignerUser)
	if err != nil {
		return fail(err)
	}
	serverUser, err := serviceCred(bsdServerUser, bsdServerUser)
	if err != nil {
		return fail(err)
	}
	// The server connects to the socket of the signer: the user of the server is in the group of the signer (the
	// unit: the group magrathea-signer). A new file of the BSDs gets the group of its folder.
	if !containsGid(serverUser.Groups, signerUser.Gid) {
		return fail(fmt.Errorf("the user %s is not in the group %s (magrathea install -server adds it)", bsdServerUser,
			bsdSignerUser))
	}
	// The folders of the units (StateDirectory, RuntimeDirectory): owner, group and mode.
	for _, d := range []struct {
		path     string
		uid, gid uint32
		mode     os.FileMode
	}{
		{p.signerDir, signerUser.Uid, signerUser.Gid, 0o700},
		{p.serverDir, serverUser.Uid, serverUser.Gid, 0o750},
		{p.backupDir, serverUser.Uid, serverUser.Gid, 0o750},
		{p.signerRun, signerUser.Uid, signerUser.Gid, 0o750},
		{p.serverRun, 0, serverUser.Gid, 0o750},
		{p.serverKeysDir, serverUser.Uid, serverUser.Gid, 0o700}, // ADR-0100: not in the data directory
	} {
		if err := serviceDir(d.path, d.uid, d.gid, d.mode); err != nil {
			return fail(err)
		}
	}
	syscall.Umask(0o027)
	out, logw, err := serverServiceOutput()
	if err != nil {
		return fail(err)
	}
	log := slog.New(slog.NewTextHandler(logw, nil)).With("component", "service")
	if err := ensureWrappingKey(p, int(signerUser.Uid), int(signerUser.Gid)); err != nil {
		return fail(err)
	}
	if err := ensureServerWrappingKeys(p, int(serverUser.Uid), int(serverUser.Gid)); err != nil {
		return fail(err)
	}
	_, nebulaKey := p.serverWrappingKeys()
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", serviceParentEnv()}
	nebulaArgs, nebulaEnv := p.nebulaArgs(firewall, forwardOther)
	nebulaCred := &syscall.Credential{Uid: 0, Gid: serverUser.Gid}
	signer := &serviceChild{name: "signer", self: self, args: p.signerArgs(), cred: signerUser, dir: p.signerDir,
		env: append(env, "HOME="+p.signerDir), restart: 5 * time.Second, out: out, log: log,
		want: p.signerWanted,
		// ExecStartPre of the unit: root moves the key files of the server node into the signer.
		before: func() error {
			// A time limit (S-369): the loop of the supervisor waits for the import.
			ctx, cancel := deadline(2 * time.Minute)
			defer cancel()
			c := exec.CommandContext(ctx, self, p.importArgs()...)
			c.Env, c.Dir, c.Stdout, c.Stderr = env, p.signerDir, out, out
			return c.Run()
		}}
	server := &serviceChild{name: "server", self: self, args: p.serverArgs(metrics), cred: serverUser, dir: p.serverDir,
		env: append(env, "HOME="+p.serverDir), restart: 5 * time.Second, out: out, log: log, want: p.serverWanted,
		final: 78} // RestartPreventExitStatus=78 of the unit: an error that a restart does not repair
	nebula := &serviceChild{name: "nebula", self: self, args: nebulaArgs, cred: nebulaCred, dir: p.serverDir,
		env: append(append(env, "HOME="+p.serverDir), nebulaEnv...), restart: 2 * time.Second, out: out, log: log,
		want: p.nebulaWanted,
		// ADR-0100: the wrapping key nebula-key through a pipe (as the credential of the unit of Linux): magrathea
		// nebula decrypts nebula.key.enc with it.
		keys: func() ([]byte, error) { return readWrappingKey(nebulaKey) }}
	children := []*serviceChild{signer, server, nebula}
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	log.Info("magrathea service -server started")
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-sigs:
			for i := len(children) - 1; i >= 0; i-- {
				children[i].stop()
			}
			log.Info("magrathea service -server stopped")
			return 0
		case <-tick.C:
			for _, c := range children {
				c.ensure()
			}
		}
	}
}

func containsGid(gids []uint32, gid uint32) bool {
	for _, g := range gids {
		if g == gid {
			return true
		}
	}
	return false
}

// serverServiceOutput: the log of the server service (bsdServerLog, mode 0640 with the group wheel), as serviceOutput.
func serverServiceOutput() (*os.File, io.Writer, error) {
	return serviceOutputAt(bsdServerLog)
}

// serviceChild is a child of the server service: it runs while want, as the user cred, and starts again after
// restart; an exit with the status final stops the restarts until the next start of the service.
type serviceChild struct {
	name, self string
	args, env  []string
	dir        string
	cred       *syscall.Credential
	restart    time.Duration
	out        *os.File
	log        *slog.Logger
	want       func() bool
	before     func() error           // runs before each start (as root)
	keys       func() ([]byte, error) // the keys for the pipe of the child (keystore.PassKeys); nil: none
	final      int                    // 0: none

	cmd     *exec.Cmd
	done    chan struct{}
	backoff time.Time
	ended   bool // the exit status final
}

func (c *serviceChild) running() bool {
	if c.done == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// ensure starts the child when it is wanted and stops it else.
func (c *serviceChild) ensure() {
	if c.done != nil && !c.running() && c.cmd != nil && c.cmd.ProcessState != nil {
		if code := c.cmd.ProcessState.ExitCode(); c.final != 0 && code == c.final && !c.ended {
			c.ended = true
			c.log.Error(c.name+" stopped with an error that a restart does not repair; restart the service after the "+
				"repair", "status", code)
		}
	}
	want := c.want()
	switch {
	case !want && c.running():
		c.log.Info(c.name + " stops")
		c.stop()
	case want && !c.running() && !c.ended && time.Now().After(c.backoff):
		c.backoff = time.Now().Add(c.restart)
		if err := c.start(); err != nil {
			c.log.Error(c.name, "error", err)
		}
	}
}

func (c *serviceChild) start() error {
	if c.before != nil {
		if err := c.before(); err != nil {
			return fmt.Errorf("before the start: %w", err)
		}
	}
	cmd := exec.Command(c.self, c.args...)
	cmd.Env, cmd.Dir = c.env, c.dir
	cmd.Stdout, cmd.Stderr = c.out, c.out
	cmd.SysProcAttr = serviceAttr(c.cred, 0)
	if c.keys != nil {
		k, err := c.keys()
		if err != nil {
			return fmt.Errorf("the keys of the child: %w", err)
		}
		if err := keystore.PassKeys(cmd, k); err != nil {
			return err
		}
	}
	err := cmd.Start()
	for _, f := range cmd.ExtraFiles {
		f.Close() // the child has its copy of the read end of the pipe
	}
	if err != nil {
		return err
	}
	c.cmd, c.done = cmd, make(chan struct{})
	go func(done chan struct{}) { _ = cmd.Wait(); close(done) }(c.done)
	c.log.Info(c.name+" started", "pid", cmd.Process.Pid)
	return nil
}

// stop ends the child: SIGTERM, after 10 seconds SIGKILL.
func (c *serviceChild) stop() {
	if !c.running() {
		return
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

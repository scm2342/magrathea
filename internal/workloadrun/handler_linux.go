package workloadrun

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// doneConn is the part of an embed.Conn that tells the close of the connection by the instance (plan 78 §4.8).
type doneConn interface {
	Done() <-chan struct{}
	Err() error
}

// The reasons of a stop of a handler before its end.
const (
	stopTimeout  = "timeout"
	stopCaller   = "caller"
	stopClosed   = "closed"
	stopIdentity = "identity"
)

// handle runs one handler for the connection c (plan 78 §4.3): two pipes, the copy in both directions, the
// half-close, the drain, the process group, the time limit and the stop at a change of the identity.
func (s *Server) handle(c net.Conn, id *serviceid.Identity) {
	defer c.Close()
	caller := callerOf(c)
	env, err := s.environ(id)
	if err != nil {
		s.log.Warn("a connection closed without a handler: the identity of the caller is larger than 64 KiB",
			"caller", caller)
		return
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		s.log.Error("a handler did not start", "caller", caller, "error", err)
		return
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_, _ = inR.Close(), inW.Close()
		s.log.Error("a handler did not start", "caller", caller, "error", err)
		return
	}
	cmd := exec.Command(s.cfg.Path, s.cfg.Args...)
	cmd.Env = env // the arguments are only the arguments after --; the identity is never in them
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, s.cfg.Stderr
	cmd.SysProcAttr = sysProcAttr(s.cfg.User)
	err = cmd.Start()
	_, _ = inR.Close(), outW.Close()
	if err != nil {
		_, _ = inW.Close(), outR.Close()
		s.log.Error("a handler did not start", "caller", caller, "error", err)
		return
	}
	pgid := cmd.Process.Pid
	s.track(pgid, true)
	defer s.track(pgid, false)

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	inDone := make(chan error, 1)
	go func() { inDone <- copyInput(inW, c) }()
	outDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(c, outR)
		if err == nil {
			err = closeWrite(c)
		}
		outDone <- err
	}()
	timer := time.NewTimer(s.cfg.Timeout)
	defer timer.Stop()
	dc, _ := c.(doneConn)
	var done <-chan struct{}
	if dc != nil {
		done = dc.Done()
	}
	var (
		exitErr                  error
		hasExited, outEnd, inEnd bool
		reason                   string
	)
	for reason == "" && !(hasExited && outEnd) {
		select {
		case exitErr = <-exited:
			hasExited, exited = true, nil
			s.terminate(pgid) // the children that stay in the group
		case err := <-outDone:
			outEnd, outDone = true, nil
			if err != nil {
				reason = stopCaller
			}
		case err := <-inDone:
			inEnd, inDone = true, nil
			if err != nil {
				reason = stopCaller
			}
		case <-timer.C:
			reason = stopTimeout
		case <-done:
			reason = stopClosed
		}
	}
	if reason != "" {
		if dc != nil && reason != stopTimeout {
			select {
			case <-dc.Done():
				reason = stopClosed
				if errors.Is(dc.Err(), embed.ErrIdentityChanged) {
					reason = stopIdentity
				}
			default:
			}
		}
		s.stopped(reason, caller, pgid)
		_ = c.Close() // no half-close
		if !hasExited {
			s.terminate(pgid)
			<-exited
		}
		_ = outR.Close() // a child outside the group can hold the output
		if outDone != nil {
			<-outDone
		}
		if inDone != nil {
			_ = inW.Close() // a child outside the group can hold the input: the close ends a blocked write
			<-inDone
		}
		return
	}
	s.logExit(caller, pgid, exitErr)
	if !inEnd { // the drain: read and drop the input until the end of the data of the caller, at most s.drain
		deadline := time.Now().Add(s.drain)
		_ = c.SetReadDeadline(deadline)
		_ = inW.SetWriteDeadline(deadline) // a child outside the group can hold the input
		<-inDone
	}
	_ = outR.Close()
}

// copyInput copies the data of the caller to the input of the handler and closes the input at the end of the data.
// When the handler closed its input, it reads and drops the rest. The error is an error of the connection (nil at
// the end of the data of the caller).
func copyInput(w *os.File, c net.Conn) error {
	_, err := io.Copy(w, c)
	_ = w.Close()
	if errors.Is(err, syscall.EPIPE) {
		_, err = io.Copy(io.Discard, c)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) { // the end of the drain
		return nil
	}
	return err
}

// closeWrite ends the output to the caller (the caller reads the end of the data).
func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// callerOf is the overlay address of the caller of a connection.
func callerOf(c net.Conn) string {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	return c.RemoteAddr().String()
}

// stopped logs the stop of a handler before its end.
func (s *Server) stopped(reason, caller string, pid int) {
	switch reason {
	case stopTimeout:
		s.log.Warn("a handler stopped: it reached the time limit", "caller", caller, "pid", pid,
			"timeout", s.cfg.Timeout.String())
	case stopIdentity:
		s.log.Info("a handler stopped: the identity of the caller changed", "caller", caller, "pid", pid)
	case stopClosed:
		s.log.Debug("a handler stopped: the instance closed the connection", "caller", caller, "pid", pid)
	default:
		s.log.Debug("a handler stopped: the connection of the caller ended", "caller", caller, "pid", pid)
	}
}

// logExit logs the end of a handler: the exit code 0 at the level debug, another code or a signal at the level warn
// (the overlay address of the caller, the process ID and the code; no login: the log of the host is not the audit).
func (s *Server) logExit(caller string, pid int, err error) {
	var ee *exec.ExitError
	switch {
	case err == nil:
		s.log.Debug("a handler ended", "caller", caller, "pid", pid, "code", 0)
	case errors.As(err, &ee):
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			s.log.Warn("a handler ended with a signal", "caller", caller, "pid", pid, "signal", st.Signal().String())
			return
		}
		s.log.Warn("a handler ended with an error", "caller", caller, "pid", pid, "code", ee.ExitCode())
	default:
		s.log.Warn("a handler ended with an error", "caller", caller, "pid", pid, "error", err)
	}
}

// killGroup sends a signal (the tests change it).
var killGroup = syscall.Kill

// signalGroup sends SIGTERM (kill: SIGKILL) to a process group. A group that no longer exists is no error.
func signalGroup(pgid int, kill bool) error {
	sig := syscall.SIGTERM
	if kill {
		sig = syscall.SIGKILL
	}
	if err := killGroup(-pgid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// sysProcAttr are the attributes of the start of a handler: its own process group (the signals of the end go to the
// group), SIGKILL when the command ends without its stop, and the user of the handlers (plan 78 §4.5, §4.9).
func sysProcAttr(u *User) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if u != nil {
		a.Credential = &syscall.Credential{Uid: u.UID, Gid: u.GID, Groups: u.Groups}
	}
	return a
}

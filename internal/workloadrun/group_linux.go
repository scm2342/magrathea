package workloadrun

import (
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// The signals of a process group; sigNone only checks that the group has a process.
const (
	sigNone = syscall.Signal(0)
	sigTerm = syscall.SIGTERM
	sigKill = syscall.SIGKILL
)

// errNoGroup is the error of a signal to a process group without a process.
var errNoGroup error = syscall.ESRCH

// group is the process group of a handler. The kernel can give its number to another process when the main process is
// reaped and no process of the group lives. The pidfd of the main process never means another process.
type group struct {
	pgid  int
	pidfd int            // the pidfd of the main process, or -1
	late  sync.WaitGroup // the signals that terminate still sends
}

// signal sends a signal to all processes of the group.
func (g *group) signal(sig syscall.Signal) error { return killGroup(g.pgid, g.pidfd, sig) }

// close waits for the late signals and closes the pidfd. No terminate can come after the start of close.
func (g *group) close() {
	g.late.Wait()
	if g.pidfd >= 0 {
		_ = unix.Close(g.pidfd)
	}
}

// killGroup sends a signal to the process group of a handler (the tests change it): through the pidfd (Linux 6.9).
// On an older kernel it uses the number of the group: then a short time stays (at most groupPoll after the end of the
// last process) in which the number can belong to a new group.
var killGroup = func(pgid, pidfd int, sig syscall.Signal) error {
	if pidfd >= 0 && pidfdGroupSignals() {
		return unix.PidfdSendSignal(pidfd, sig, nil, unix.PIDFD_SIGNAL_PROCESS_GROUP)
	}
	return syscall.Kill(-pgid, sig)
}

// pidfdGroupSignals reports whether the kernel (and the system call filter of the unit) permits a signal to a process
// group through a pidfd. The check sends no signal; ESRCH: this process is not the leader of its group.
var pidfdGroupSignals = sync.OnceValue(func() bool {
	fd, err := unix.PidfdOpen(unix.Getpid(), 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	err = unix.PidfdSendSignal(fd, 0, nil, unix.PIDFD_SIGNAL_PROCESS_GROUP)
	return err == nil || err == unix.ESRCH
})

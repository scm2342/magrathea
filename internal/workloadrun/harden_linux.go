package workloadrun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Harden prepares the process of the command before a handler can start (plan 78 §4.2 step 1, §4.4): each inherited
// descriptor from 3 up becomes close-on-exec; the process is not dumpable (a process of the same user can not read its
// memory or its environment); the inheritable and the ambient capabilities are cleared and no_new_privs is set, on
// each thread (attributes of a thread that a child inherits).
func Harden() error { return harden(false) }

// harden is Harden; fallback: the list of /proc/self/fd also on a kernel with close_range (a test).
func harden(fallback bool) error {
	if err := closeOnExecFrom3(fallback); err != nil {
		return fmt.Errorf("the inherited descriptors: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("not dumpable: %w", err)
	}
	if err := clearInheritable(); err != nil {
		return fmt.Errorf("the inheritable capabilities: %w", err)
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL,
		0); e != 0 {
		return fmt.Errorf("the ambient capabilities: %w", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	return nil
}

// closeOnExecFrom3 makes each descriptor from 3 up close-on-exec: close_range (Linux 5.11), else the list of
// /proc/self/fd with F_SETFD.
func closeOnExecFrom3(fallback bool) error {
	if !fallback {
		err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
			return err
		}
	}
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		return err
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close() // its own descriptor is in the list; it is close-on-exec and closed now
	if err != nil {
		return err
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil || fd < 3 {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil &&
			!errors.Is(err, unix.EBADF) {
			return fmt.Errorf("descriptor %d: %w", fd, err)
		}
	}
	return nil
}

// clearInheritable clears the inheritable capabilities of each thread: they stay over execve, and a handler must have
// none (a unit with AmbientCapabilities= sets them). The permitted and the effective sets stay (-handler-user needs
// CAP_SETUID and CAP_SETGID).
func clearInheritable() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	if data[0].Inheritable == 0 && data[1].Inheritable == 0 {
		return nil
	}
	data[0].Inheritable, data[1].Inheritable = 0, 0
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	return nil
}

// CanSetID reports whether the process can run its handlers as another user: CAP_SETUID and CAP_SETGID for the start,
// CAP_KILL for the end (the signals to the processes of the other user), in its effective set (plan 78 §4.9).
func CanSetID() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false
	}
	return hasHandlerUserCaps(data[0].Effective)
}

// hasHandlerUserCaps reports whether the lower word of an effective set has CAP_SETUID, CAP_SETGID and CAP_KILL (all
// three are below 32).
func hasHandlerUserCaps(eff uint32) bool {
	need := uint32(1)<<unix.CAP_SETUID | uint32(1)<<unix.CAP_SETGID | uint32(1)<<unix.CAP_KILL
	return eff&need == need
}

package wgbridge

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// nsThread is one locked thread of the process in the network namespace of the bridge (plan 58 §9). The other
// threads stay in the namespace of the host: there Nebula has its UDP socket and WireGuard the socket of wg0. Work
// that makes a socket, a device or a child process in the namespace runs on this thread; a socket stays in its
// namespace when another thread uses it.
type nsThread struct {
	work chan func()
	fd   int // the namespace (/proc/thread-self/ns/net of the thread), for the move of a link into it
}

// newNSThread makes a new network namespace on a new locked thread (needs CAP_SYS_ADMIN). The namespace ends with
// the process: its devices (wg0, the Nebula device of the identity) go away with it.
func newNSThread() (*nsThread, error) {
	t := &nsThread{work: make(chan func())}
	errc := make(chan error, 1)
	go func() {
		// The thread stays locked: it is never used again for other goroutines. A goroutine that ends while it is
		// locked ends its thread too (the Go runtime does not reuse a thread in another namespace).
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("the network namespace: %w", err)
			return
		}
		fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- fmt.Errorf("the network namespace: %w", err)
			return
		}
		t.fd = fd
		errc <- nil
		for f := range t.work {
			f()
		}
	}()
	if err := <-errc; err != nil {
		return nil, err
	}
	return t, nil
}

// Do runs f on the thread of the namespace and returns its error.
func (t *nsThread) Do(f func() error) error {
	done := make(chan error, 1)
	t.work <- func() { done <- f() }
	return <-done
}

// capSysAdmin is the number of CAP_SYS_ADMIN.
const capSysAdmin = 21

// dropSysAdmin removes CAP_SYS_ADMIN from all threads of the process (effective, permitted and inheritable; the
// kernel then removes it from the ambient set). The bridge needs it only to make its namespace (plan 58 §8): it drops
// it before it reads data from the network. The unit has NoNewPrivileges, thus no program gets it again.
func dropSysAdmin() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	if data[0].Permitted&(1<<capSysAdmin) == 0 {
		return nil
	}
	// data[0] has the capabilities 0 to 31, data[1] 32 to 63.
	data[0].Effective &^= 1 << capSysAdmin
	data[0].Permitted &^= 1 << capSysAdmin
	data[0].Inheritable &^= 1 << capSysAdmin
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])), 0)
	if errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	return checkNoSysAdmin()
}

// checkNoSysAdmin reports an error when the thread still has CAP_SYS_ADMIN.
func checkNoSysAdmin() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	if (data[0].Permitted|data[0].Effective)&(1<<capSysAdmin) != 0 {
		return errors.New("CAP_SYS_ADMIN is still there")
	}
	return nil
}

// writeSysctl writes a value of /proc/sys. In the thread of the namespace, the values of /proc/sys/net are the
// values of the namespace.
func writeSysctl(path, value string) error {
	if err := os.WriteFile(path, []byte(value), 0); err != nil {
		return fmt.Errorf("sysctl %s: %w", path, err)
	}
	return nil
}

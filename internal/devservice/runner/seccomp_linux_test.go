package runner

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/scm2342/magrathea/internal/devfeature"
)

// TestDenyUnixSockets (plan 64 §4, R-04): after the filter, the process (each thread) can not open a unix socket,
// also not with socketpair; a UDP socket of IPv4 and IPv6 (Nebula) still opens, and a passed unix socket still
// works. It runs in a child process: the filter can not be undone.
func TestDenyUnixSockets(t *testing.T) {
	if os.Getenv("MAGRATHEA_SECCOMP_CHILD") != "" {
		pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := DenyUnixSockets(); err != nil {
			t.Fatal(err)
		}
		res := make(chan error)
		go func() {
			fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err == nil {
				syscall.Close(fd)
			}
			res <- err
		}()
		if err := <-res; !errors.Is(err, syscall.EACCES) {
			t.Fatalf("a unix socket after the filter: %v", err)
		}
		if _, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("a socket pair after the filter: %v", err)
		}
		for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
			fd, err := syscall.Socket(family, syscall.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatalf("a UDP socket of family %d: %v", family, err)
			}
			syscall.Close(fd)
		}
		if _, err := syscall.Write(pair[0], []byte("x")); err != nil {
			t.Fatalf("an existing unix socket: %v", err)
		}
		// S-466 (SR-2026-12-22): IORING_OP_SOCKET makes a unix socket inside io_uring_enter, past the check of
		// socket(2); a sibling proxy of the same uid gives its descriptors to ptrace and pidfd_getfd. The filter
		// refuses these calls.
		var params [120]byte
		for _, c := range []struct {
			name string
			nr   uintptr
			args [3]uintptr
		}{
			{"io_uring_setup", unix.SYS_IO_URING_SETUP, [3]uintptr{4, uintptr(unsafe.Pointer(&params[0]))}},
			{"io_uring_enter", unix.SYS_IO_URING_ENTER, [3]uintptr{^uintptr(0)}},
			{"io_uring_register", unix.SYS_IO_URING_REGISTER, [3]uintptr{^uintptr(0)}},
			{"ptrace", unix.SYS_PTRACE, [3]uintptr{unix.PTRACE_PEEKDATA, uintptr(os.Getppid())}},
			{"pidfd_getfd", unix.SYS_PIDFD_GETFD, [3]uintptr{^uintptr(0)}},
			{"process_vm_readv", unix.SYS_PROCESS_VM_READV, [3]uintptr{uintptr(os.Getppid())}},
			{"process_vm_writev", unix.SYS_PROCESS_VM_WRITEV, [3]uintptr{uintptr(os.Getppid())}},
		} {
			r, _, errno := syscall.Syscall(c.nr, c.args[0], c.args[1], c.args[2])
			if errno != syscall.EPERM {
				t.Errorf("%s after the filter: %d, %v (want EPERM)", c.name, int(r), errno)
			}
		}
		return
	}
	if !SeccompSupported() {
		t.Skip("the filter does not know this architecture")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDenyUnixSockets$", "-test.v")
	cmd.Env = append(os.Environ(), "MAGRATHEA_SECCOMP_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("the child: %v\n%s", err, out)
	}
}

// TestSeccompArches (plan 64 §4): the host reports device/service-identity only where the proxies have the filter.
func TestSeccompArches(t *testing.T) {
	if SeccompSupported() != devfeature.UnixBackends() {
		t.Errorf("the filter %v, the unix backends of the host %v", SeccompSupported(), devfeature.UnixBackends())
	}
}

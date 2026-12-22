package runner

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrNoSeccompArch: the filter of DenyUnixSockets does not know this architecture (plan 64 §4).
var ErrNoSeccompArch = errors.New("the seccomp filter of the proxies does not know this architecture")

// seccompArches are the architectures of the filter (technical default of plan 64): their kernels have no
// socketcall, so the filter sees the family of each new socket. On linux/386 Go itself creates its sockets through
// socketcall: there the proxies run without the filter, and the host has no backend on a unix socket.
var seccompArches = map[string]uint32{
	"amd64":   unix.AUDIT_ARCH_X86_64,
	"arm64":   unix.AUDIT_ARCH_AARCH64,
	"riscv64": unix.AUDIT_ARCH_RISCV64,
}

// SeccompSupported reports whether DenyUnixSockets knows the architecture of this binary.
func SeccompSupported() bool { _, ok := seccompArches[runtime.GOARCH]; return ok }

// deniedCalls are the system calls that the filter refuses with EPERM (S-466, SR-2026-12-22): io_uring makes a
// socket inside io_uring_enter (IORING_OP_SOCKET), and seccomp does not see its family; ptrace, pidfd_getfd and
// process_vm_readv/writev can take a descriptor or the memory of a sibling proxy of the same uid. Go and Nebula do
// not use them.
var deniedCalls = []uint32{
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_PTRACE, unix.SYS_PIDFD_GETFD, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
}

// denyUnixFilter is the BPF program of DenyUnixSockets: socket(AF_UNIX, …) and socketpair(AF_UNIX, …) fail with
// EACCES, the calls of deniedCalls fail with EPERM, a system call of another ABI (x32, a 32-bit compat call) ends
// the process, each other call is permitted.
func denyUnixFilter(arch uint32) []unix.SockFilter {
	const (
		offNr   = 0  // seccomp_data.nr
		offArch = 4  // seccomp_data.arch
		offArg0 = 16 // seccomp_data.args[0], the low 32 bits (little endian)
		x32     = 0x40000000
	)
	ld := func(off uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
	}
	jeq := func(k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: k, Jt: jt, Jf: jf}
	}
	ret := func(k uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k} }
	// The layout: 0-3 the architecture and the number, 4 x32, 5-6 socket and socketpair, then one jump for each
	// denied call, allow, the check of the family, allow, EACCES, EPERM.
	n := len(deniedCalls)
	args := 7 + n + 1   // ld(offArg0)
	eacces := args + 3  // ret EACCES
	eperm := eacces + 1 // ret EPERM
	to := func(i, target int) uint8 { return uint8(target - i - 1) }
	f := []unix.SockFilter{
		/* 0 */ ld(offArch),
		/* 1 */ jeq(arch, 1, 0), // → 3
		/* 2 */ ret(unix.SECCOMP_RET_KILL_PROCESS),
		/* 3 */ ld(offNr),
		/* 4 */ {Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32, Jt: to(4, eacces)},
		/* 5 */ jeq(uint32(unix.SYS_SOCKET), to(5, args), 0),
		/* 6 */ jeq(uint32(unix.SYS_SOCKETPAIR), to(6, args), 0),
	}
	for i, nr := range deniedCalls {
		f = append(f, jeq(nr, to(7+i, eperm), 0))
	}
	f = append(f,
		ret(unix.SECCOMP_RET_ALLOW),
		ld(offArg0),
		jeq(unix.AF_UNIX, 1, 0), // → EACCES
		ret(unix.SECCOMP_RET_ALLOW),
		ret(unix.SECCOMP_RET_ERRNO|uint32(unix.EACCES)&unix.SECCOMP_RET_DATA),
		ret(unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)&unix.SECCOMP_RET_DATA),
	)
	return f
}

// DenyUnixSockets installs a seccomp filter on all threads of this process (and its children): the process can not
// open a unix socket, also not through io_uring, and can not reach a sibling process (plan 64 §4, R-04, S-466). Thus a compromised proxy can not connect to the backend of another service:
// only its supervisor connects, and passes the descriptor. The process can not undo it.
func DenyUnixSockets() error {
	arch, ok := seccompArches[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("%w (%s)", ErrNoSeccompArch, runtime.GOARCH)
	}
	filter := denyUnixFilter(arch)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 {
		return fmt.Errorf("seccomp: no_new_privs: %w", errno)
	}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("seccomp: the filter: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: the thread %d could not take the filter", r)
	}
	return nil
}

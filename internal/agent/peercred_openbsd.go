//go:build openbsd

package agent

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sockpeercred is struct sockpeercred of OpenBSD (sys/socket.h): the answer of SO_PEERCRED.
type sockpeercred struct {
	uid uint32
	gid uint32
	pid int32
}

// peerCred returns the process and the user at the other end of a Unix socket (SO_PEERCRED of OpenBSD; plan 57
// §4.1). x/sys has no function for struct sockpeercred, and Go on OpenBSD makes no direct system calls (only
// through libc): the call uses the getsockopt of Timeval (16 bytes), and the kernel writes the 12 bytes of
// struct sockpeercred to its start.
func peerCred(c net.Conn) (pid, uid uint32, err error) {
	uc, ok := unwrapConn(c).(*net.UnixConn)
	if !ok {
		return 0, 0, errors.New("agent: not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		var tv *unix.Timeval
		if tv, cerr = unix.GetsockoptTimeval(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); cerr != nil {
			return
		}
		pc := (*sockpeercred)(unsafe.Pointer(tv))
		uid, pid = pc.uid, uint32(pc.pid)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return pid, uid, nil
}

//go:build freebsd

package agent

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// xucred is struct xucred of FreeBSD (sys/ucred.h) with the field cr_pid of its union (FreeBSD 13 and later; 0 on an
// older kernel). x/sys has the union as a blank field.
type xucred struct {
	version uint32
	uid     uint32
	ngroups int16
	groups  [16]uint32
	_       uint32
	pid     int32
	_       uint32
}

// peerCred returns the process and the user at the other end of a Unix socket (LOCAL_PEERCRED of FreeBSD; plan 57
// §4.1).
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
		var xu *unix.Xucred
		if xu, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); cerr != nil {
			return
		}
		x := (*xucred)(unsafe.Pointer(xu))
		uid, pid = x.uid, uint32(x.pid)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return pid, uid, nil
}

// The layout of xucred must be the layout of unix.Xucred (the size of the kernel struct).
var _ [unsafe.Sizeof(unix.Xucred{}) - unsafe.Sizeof(xucred{})]struct{}
var _ [unsafe.Sizeof(xucred{}) - unsafe.Sizeof(unix.Xucred{})]struct{}

//go:build darwin

package agent

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// peerCred returns the process and the user at the other end of a Unix socket (LOCAL_PEERCRED and LOCAL_PEERPID of
// macOS; plan 51 §2).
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
		uid = xu.Uid
		var p int
		if p, cerr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); cerr == nil {
			pid = uint32(p)
		}
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return pid, uid, nil
}

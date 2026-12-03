//go:build linux

package agent

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// peerCred returns the process and the user at the other end of a Unix socket (SO_PEERCRED).
func peerCred(c net.Conn) (pid, uid uint32, err error) {
	uc, ok := unwrapConn(c).(*net.UnixConn)
	if !ok {
		return 0, 0, errors.New("agent: not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return uint32(cred.Pid), cred.Uid, nil
}

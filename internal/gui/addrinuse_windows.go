package gui

import (
	"errors"
	"syscall"
)

// wsaeaddrinuse is WSAEADDRINUSE: Windows gives it for a port that another socket holds (the package syscall has no
// name for it, and syscall.EADDRINUSE does not match it).
const wsaeaddrinuse syscall.Errno = 10048

// addrInUse tells if the error of a listen is "the address is in use".
func addrInUse(err error) bool {
	return errors.Is(err, wsaeaddrinuse) || errors.Is(err, syscall.EADDRINUSE)
}

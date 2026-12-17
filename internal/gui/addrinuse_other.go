//go:build !windows

package gui

import (
	"errors"
	"syscall"
)

// addrInUse tells if the error of a listen is "the address is in use".
func addrInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

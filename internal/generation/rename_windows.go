package generation

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// errSharingViolation is ERROR_SHARING_VIOLATION (the package syscall has no name for it).
const errSharingViolation syscall.Errno = 32

// replace renames oldpath over newpath. Windows refuses the replacement while another handle has newpath open (a
// reader, or a second writer in its own rename at the same time): ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION. Then
// replace tries again for at most one second (plan 52 step b; the loop of the agent and its socket both save
// agent.json).
func replace(oldpath, newpath string) error {
	deadline := time.Now().Add(time.Second)
	for {
		err := os.Rename(oldpath, newpath)
		if err == nil || time.Now().After(deadline) ||
			!(errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, errSharingViolation)) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

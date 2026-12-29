//go:build unix

package embed

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"
)

// checkDir refuses a directory that another user can open (plan 73 §4, DR-15): the owner is the user of the process;
// the mode has no bits for others, and bits for the group only when the group is a group of the process (for example
// the fsGroup of a pod).
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("embed: the key directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("embed: the key directory %s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("embed: the owner of the key directory is not known")
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("embed: the key directory %s has the owner %d, not the user of the process (%d)", dir, st.Uid,
			os.Geteuid())
	}
	mode := fi.Mode().Perm()
	if mode&0o007 != 0 {
		return fmt.Errorf("embed: other users can open the key directory %s (mode %#o): use 0700", dir, mode)
	}
	if mode&0o070 != 0 {
		groups, err := os.Getgroups()
		if err != nil {
			return err
		}
		if gid := int(st.Gid); gid != os.Getegid() && !slices.Contains(groups, gid) {
			return fmt.Errorf("embed: the group %d of the key directory %s is not a group of the process (mode %#o): "+
				"use 0700", gid, dir, mode)
		}
	}
	return nil
}

// lockDir takes the lock of the key directory; a second process gets an error.
func lockDir(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) // S-638: no link
	if err != nil {
		return nil, fmt.Errorf("embed: the lock of the key directory: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("embed: another process uses the key directory: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// readState reads the state file without a link (S-638): it must be a regular file of the user of the process with
// no bits for the group and for others.
func readState(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("the state file %s is a link", path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("the state file %s is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("the state file %s does not have the user of the process as its owner", path)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("other users can open the state file %s (mode %#o): use 0600", path, mode)
	}
	return io.ReadAll(f)
}

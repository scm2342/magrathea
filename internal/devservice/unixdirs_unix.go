//go:build unix

package devservice

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// CheckUnixDirs checks the directories of the path of a unix socket (plan 64 §4, as S-245): no symbolic link in the
// path (also not the socket itself), and each directory is owned by root or by the owner and no group or other user
// can write it. Thus no other local user can put a false socket at the path. The socket itself need not exist yet
// (or be visible to the caller).
func CheckUnixDirs(path string, owner uint32) error {
	if err := CheckUnixPath(path); err != nil {
		return err
	}
	return checkUnixDirs(path, owner, "/")
}

// checkUnixDirs is CheckUnixDirs up to the directory top (the tests: a folder below a temporary folder).
func checkUnixDirs(path string, owner uint32, top string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unix socket %s: a symbolic link", path)
	} else if err == nil && fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("unix socket %s: not a socket", path)
	} else if err != nil && !os.IsNotExist(err) && !os.IsPermission(err) {
		// A directory that only the application and the supervisor can open (the agent can not): the supervisor
		// checks the socket again at each connect.
		return fmt.Errorf("unix socket %s: %w", path, err)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("unix socket %s: the directory %s: %w", path, dir, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("unix socket %s: the directory %s is a symbolic link", path, dir)
		case !fi.IsDir():
			return fmt.Errorf("unix socket %s: %s is not a directory", path, dir)
		case !ok || (st.Uid != 0 && st.Uid != owner):
			return fmt.Errorf("unix socket %s: the directory %s is not owned by root or by the owner %d", path, dir,
				owner)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("unix socket %s: the group or the others can write the directory %s (mode %s)", path,
				dir, fi.Mode().Perm())
		}
		if dir == top || dir == "/" {
			return nil
		}
	}
}

//go:build !windows

package replacefile

import "os"

// Replace renames oldpath over newpath (atomic on Unix, also while others have newpath open).
func Replace(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

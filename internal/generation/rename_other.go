//go:build !windows

package generation

import "os"

// replace renames oldpath over newpath (atomic on Unix, also while others have newpath open).
func replace(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

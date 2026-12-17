//go:build !windows

package generation

import (
	"os"
	"path/filepath"
	"strconv"
)

// targetFile is the file of the target of current on Windows; no generation has a file of this name.
const targetFile = ".target"

func (s Store) readLink(name string) (string, error) { return os.Readlink(filepath.Join(s.Base, name)) }

// link points <Base>/<name> to generation n atomically: a new symlink, renamed over the old one.
func (s Store) link(name string, n int) error {
	tmp := filepath.Join(s.Base, name+".new")
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join("generations", strconv.Itoa(n)), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.Base, name)); err != nil {
		return err
	}
	return syncDir(s.Base)
}

// cleanLinks: no files of the links of Windows.
func (s Store) cleanLinks() {}

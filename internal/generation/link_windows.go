package generation

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// targetFile is the file in the folder current with its target (generations/<n>).
const targetFile = ".target"

// The temporary folders of a change of current: the new copy, and the old current until the new one is in place.
const (
	newPrefix = "current.new-"
	oldPrefix = "current.old-"
)

// readLink is the target of current (the file .target in the folder) or of previous (a file with the target). A
// missing current after a crash in the middle of a change is the old current again (recoverCurrent).
func (s Store) readLink(name string) (string, error) {
	path := filepath.Join(s.Base, name)
	if name == "current" {
		path = filepath.Join(path, targetFile)
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && name == "current" {
		if rerr := s.recoverCurrent(); rerr != nil {
			return "", rerr
		}
		b, err = os.ReadFile(path)
	}
	return strings.TrimSpace(string(b)), err
}

// link points <Base>/<name> to generation n. previous: a file, written atomically. current: a copy of the generation
// in a new folder (its .target last), then the old current gets a temporary name and the copy gets the name current.
// Between the two renames current does not exist: a reader gets the old current back (recoverCurrent).
func (s Store) link(name string, n int) error {
	target := "generations/" + strconv.Itoa(n)
	if name != "current" {
		return WriteFileAtomic(filepath.Join(s.Base, name), []byte(target+"\n"), 0o640)
	}
	tmp, err := os.MkdirTemp(s.Base, newPrefix)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(tmp)
		}
	}()
	entries, err := os.ReadDir(s.dir(n))
	if err != nil {
		return err
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(s.dir(n), e.Name()))
		if err != nil {
			return err
		}
		if err := writeSync(filepath.Join(tmp, e.Name()), b, 0o640); err != nil {
			return err
		}
	}
	if err := writeSync(filepath.Join(tmp, targetFile), []byte(target+"\n"), 0o640); err != nil {
		return err
	}
	cur := filepath.Join(s.Base, "current")
	old := filepath.Join(s.Base, oldPrefix+strings.TrimPrefix(filepath.Base(tmp), newPrefix))
	if err := replace(cur, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := replace(tmp, cur); err != nil {
		_ = replace(old, cur) // the old current again
		return err
	}
	done = true
	os.RemoveAll(old)
	return nil
}

// recoverCurrent gives the name current back to the newest old current, when a change stopped between its renames.
func (s Store) recoverCurrent() error {
	olds, err := filepath.Glob(filepath.Join(s.Base, oldPrefix+"*"))
	if err != nil || len(olds) == 0 {
		return err
	}
	best, bestN := "", -1
	for _, o := range olds {
		b, err := os.ReadFile(filepath.Join(o, targetFile))
		if err != nil {
			continue
		}
		t := strings.TrimSpace(string(b))
		if n, err := strconv.Atoi(strings.TrimPrefix(t, "generations/")); err == nil && n > bestN {
			best, bestN = o, n
		}
	}
	if best == "" {
		return nil
	}
	err = replace(best, filepath.Join(s.Base, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return nil // another reader took it
	}
	if _, serr := os.Stat(filepath.Join(s.Base, "current", targetFile)); serr == nil {
		return nil // current exists again (also when another writer won)
	}
	return err
}

// cleanLinks removes the temporary folders of changes that stopped (older than a minute: not the change of another
// writer that runs now).
func (s Store) cleanLinks() {
	for _, p := range []string{newPrefix, oldPrefix} {
		matches, _ := filepath.Glob(filepath.Join(s.Base, p+"*"))
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && time.Since(fi.ModTime()) > time.Minute {
				os.RemoveAll(m)
			}
		}
	}
}

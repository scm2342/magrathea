//go:build !magrathea_agent

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/scm2342/magrathea/internal/admin"
)

// tokenFile is the file of -out for a token that a change set makes (S-678). The command opens it and writes the token
// before it submits the change set: a path that can not be written, or a full disk, is an error before the change, so a
// key rotation never ends the old key without the new token. The token is in a new file next to the path until the
// change set is accepted, so a refused change keeps an older file. nil: no -out.
type tokenFile struct {
	path string
	f    *os.File
	temp bool // f is a new file next to path; else the path itself (a device or a pipe, for example /dev/stdout)
	keep bool
}

// openTokenFile opens the file for the path ("": nil).
func openTokenFile(path string) (*tokenFile, error) {
	if path == "" {
		return nil, nil
	}
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.IsDir():
		return nil, fmt.Errorf("-out: %s is a directory", path)
	case err == nil && !fi.Mode().IsRegular():
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return nil, fmt.Errorf("-out: %w", err)
		}
		return &tokenFile{path: path, f: f}, nil
	case err == nil:
		if path, err = filepath.EvalSymlinks(path); err != nil { // the file of a link, not the link
			return nil, fmt.Errorf("-out: %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("-out: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".new-*") // the mode 0600
	if err != nil {
		return nil, fmt.Errorf("-out: %w (nothing changed)", err)
	}
	return &tokenFile{path: path, f: f, temp: true}, nil
}

// write writes the token before the change set.
func (t *tokenFile) write(tok string) error {
	if t == nil || !t.temp {
		return nil
	}
	if _, err := t.f.WriteString(tok + "\n"); err != nil {
		return fmt.Errorf("-out: %w (nothing changed)", err)
	}
	if err := t.f.Sync(); err != nil {
		return fmt.Errorf("-out: %w (nothing changed)", err)
	}
	return nil
}

// failed gives the error of the submit. When its result is not known, the new token stays in its file: the server nodes
// can have the change.
func (t *tokenFile) failed(err error) error {
	if t == nil || !t.temp || !admin.ResultUnknown(err) {
		return err
	}
	t.keep = true
	return fmt.Errorf("%w\nThe result of the change is not known. The new token is in %s: keep it if the change is there "+
		"(magrathea change list), else delete it", err, t.f.Name())
}

// commit gives the file its name after the change set was accepted.
func (t *tokenFile) commit(tok string) error {
	if !t.temp {
		_, err := t.f.WriteString(tok + "\n")
		return err
	}
	t.keep = true
	name := t.f.Name()
	if err := t.f.Close(); err != nil {
		return fmt.Errorf("the change set is accepted; the token is in %s: %w", name, err)
	}
	if err := os.Rename(name, t.path); err != nil {
		return fmt.Errorf("the change set is accepted; the token is in %s: %w", name, err)
	}
	return nil
}

// close closes the file and removes the new file that did not get its name.
func (t *tokenFile) close() {
	if t == nil {
		return
	}
	_ = t.f.Close()
	if t.temp && !t.keep {
		_ = os.Remove(t.f.Name())
	}
}

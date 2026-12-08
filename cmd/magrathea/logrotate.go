package main

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// rotatingLog is a log file that the service writes and rotates itself (S-182, macOS): at max bytes, path becomes
// path.0, path.0 becomes path.1, …, keep old files. A new file has the mode 0640 and the group gid (-1: no change).
type rotatingLog struct {
	path string
	max  int64
	keep int
	gid  int

	mu   sync.Mutex
	f    *os.File
	size int64
}

// open opens the file to append (it makes it when necessary).
func (r *rotatingLog) open() error {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	// The mode also of a file of an older release (launchd made it readable by each user).
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return err
	}
	if r.gid >= 0 {
		if err := f.Chown(-1, r.gid); err != nil {
			f.Close()
			return err
		}
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, fi.Size()
	return nil
}

// rotate moves the files one place up and opens a new file.
func (r *rotatingLog) rotate() error {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
	os.Remove(fmt.Sprintf("%s.%d", r.path, r.keep-1))
	for i := r.keep - 2; i >= 0; i-- {
		os.Rename(fmt.Sprintf("%s.%d", r.path, i), fmt.Sprintf("%s.%d", r.path, i+1))
	}
	if err := os.Rename(r.path, r.path+".0"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return r.open()
}

// Write appends p; it rotates first when p does not fit.
func (r *rotatingLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.max {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// copyLines copies the output of the children (a pipe) into the log until the pipe ends.
func copyLines(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
}

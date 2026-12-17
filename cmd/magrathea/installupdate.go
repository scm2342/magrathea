package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// replaceFile copies src to dst through a new file (the update of the binary and of wintun.dll on Windows). A dst
// that runs (for example the tray of a user) can not change, but can get another name: it gets the name
// dst.old-<time>, and a later installation removes it when it no longer runs. S-392: a new name each time, so that an
// old copy that still runs does not stop the next update. src that is dst stays.
func replaceFile(src, dst string) error {
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	removeOldCopies(dst)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	old := ""
	if _, err := os.Stat(dst); err == nil {
		old = dst + ".old-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		if err := os.Rename(dst, old); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		if old != "" {
			_ = os.Rename(old, dst) // the old copy again
		}
		os.Remove(tmp)
		return err
	}
	removeOldCopies(dst)
	return nil
}

// removeOldCopies removes the old copies of dst of earlier updates; a copy that still runs stays until the next one.
func removeOldCopies(dst string) {
	old, _ := filepath.Glob(dst + ".old*")
	for _, p := range old {
		_ = os.Remove(p)
	}
}

// servicesStoppedFor stops the services (in the order of names), runs update, and starts the stopped services again
// when a stop or the update fails (S-392: a failed update left the device without a tunnel and without an agent). On
// success the update starts them itself (after their new registration).
func servicesStoppedFor(names []string, stop, start func(string) error, update func() error) error {
	var stopped []string
	restart := func(err error) error {
		for _, s := range stopped {
			if serr := start(s); serr != nil {
				err = errors.Join(err, serr)
			}
		}
		return err
	}
	for _, s := range names {
		if err := stop(s); err != nil {
			return restart(err)
		}
		stopped = append(stopped, s)
	}
	if err := update(); err != nil {
		return restart(err)
	}
	return nil
}

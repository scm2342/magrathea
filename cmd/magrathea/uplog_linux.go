//go:build linux

package main

// The size limit of nebula.log of `sudo magrathea up` (S-573). Nebula has the file open with O_APPEND, so `up` can
// not move it: above the limit, `up` copies the newest part into nebula.log.1, truncates nebula.log, and compresses
// nebula.log.1 into nebula.log.1.gz. Root does each operation in the directory of the user through userDir: only a
// regular file of the user with one link, one descriptor for the size, the copy and the truncation (F25).

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// logLimit is the size limit of nebula.log.
const logLimit = 5 << 20

// logRotator limits the size of the log rel. Its check runs in the supervision loop of `up`; the compression runs in
// one goroutine at a time.
type logRotator struct {
	d     *userDir
	log   *slog.Logger
	limit int64
	// the names (relative to d)
	file, old, oldTmp, gz, gzTmp string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	busy   bool            // a compression runs
	warned map[string]bool // one warning for each cause, until the next success
}

func newLogRotator(d *userDir, rel string, log *slog.Logger) *logRotator {
	ctx, cancel := context.WithCancel(context.Background())
	return &logRotator{d: d, log: log, limit: logLimit, file: rel, old: rel + ".1", oldTmp: rel + ".1.tmp",
		gz: rel + ".1.gz", gzTmp: rel + ".1.gz.tmp", ctx: ctx, cancel: cancel, warned: map[string]bool{}}
}

// stop ends the compression and waits for it: `up` calls it before it closes the directory.
func (r *logRotator) stop() {
	r.cancel()
	r.wg.Wait()
}

// warn logs one warning for the cause key, until ok(key).
func (r *logRotator) warn(key, msg string, args ...any) {
	r.mu.Lock()
	first := !r.warned[key]
	r.warned[key] = true
	r.mu.Unlock()
	if first {
		r.log.Warn(msg, args...)
	}
}

func (r *logRotator) ok(key string) {
	r.mu.Lock()
	delete(r.warned, key)
	r.mu.Unlock()
}

// check compares the size of the log with the limit. Above it: the truncation first; the copy of the newest part only
// when no old file waits for its compression and the copy succeeds.
func (r *logRotator) check() {
	r.compressOld()
	f, err := r.d.openOwned(r.file, unix.O_RDWR)
	if errors.Is(err, unix.ENOENT) {
		return
	}
	if err != nil {
		r.warn("file", "the size of the Nebula log is not limited", "file", r.file, "error", err)
		return
	}
	r.ok("file")
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || st.Size() <= r.limit {
		return
	}
	size := st.Size()
	r.mu.Lock()
	busy := r.busy
	r.mu.Unlock()
	if busy || r.d.exists(r.old) {
		if size <= 2*r.limit {
			return // the old file waits for its compression
		}
		r.warn("old", "the Nebula log is truncated without a copy: the old file is still there", "file", r.old)
	} else if err := r.copyTail(f, size); err != nil {
		r.warn("copy", "the Nebula log is truncated without a copy", "error", err)
	} else {
		r.ok("copy")
		r.ok("old")
	}
	if err := f.Truncate(0); err != nil {
		r.warn("truncate", "the Nebula log is not truncated", "file", r.file, "error", err)
		return
	}
	r.ok("truncate")
	r.compressOld()
}

// copyTail copies the newest part of f (at most the limit, from the start of a line) into the old file.
func (r *logRotator) copyTail(f io.ReaderAt, size int64) error {
	off := max(0, size-r.limit)
	src := bufio.NewReader(io.NewSectionReader(f, off, size-off))
	if off > 0 {
		if _, err := src.ReadString('\n'); err != nil { // a part of a line
			return fmt.Errorf("%s: no complete line in the last %d bytes", r.file, r.limit)
		}
	}
	dst, err := r.d.create(r.oldTmp, 0o640, false)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.d.rename(r.oldTmp, r.old)
	}
	if err != nil {
		_ = r.d.remove(r.oldTmp)
	}
	return err
}

// compressOld starts the compression of the old file when it is there and no compression runs.
func (r *logRotator) compressOld() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy || r.ctx.Err() != nil || !r.d.exists(r.old) {
		return
	}
	r.busy = true
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		err := r.compress()
		r.mu.Lock()
		r.busy = false
		r.mu.Unlock()
		if err != nil {
			if r.ctx.Err() == nil {
				r.warn("compress", "the old Nebula log is not compressed; the next check tries again", "file", r.old,
					"error", err)
			}
			return
		}
		r.ok("compress")
	}()
}

// compress writes the old file into the gzip file and removes it. A failure leaves the old file.
func (r *logRotator) compress() error {
	src, err := r.d.openOwned(r.old, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := r.d.create(r.gzTmp, 0o640, false)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(dst)
	_, err = io.Copy(zw, ctxReader{r.ctx, io.LimitReader(src, r.limit)})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.d.rename(r.gzTmp, r.gz)
	}
	if err != nil {
		_ = r.d.remove(r.gzTmp)
		return err
	}
	return r.d.remove(r.old)
}

// ctxReader stops a read when its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// The limits of the lines of a failed start of Nebula.
const (
	newLinesMax   = 20
	newBytesMax   = 4 << 10
	newLineLenMax = 200
)

// newLogLines gives the lines that Nebula wrote into the log rel after the offset from (a truncated log: from its
// start): at most newLinesMax lines of the last newBytesMax bytes, each line at most newLineLenMax characters, with
// the control characters escaped (the file is of the user; root prints it into a terminal).
func (d *userDir) newLogLines(rel string, from int64) []string {
	f, err := d.openOwned(rel, unix.O_RDONLY)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	size := st.Size()
	if size < from {
		from = 0
	}
	off := max(from, size-newBytesMax)
	b := make([]byte, size-off)
	n, _ := f.ReadAt(b, off)
	text := string(b[:n])
	if off > from { // the first line is a part
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	lines = lines[max(0, len(lines)-newLinesMax):]
	for i, l := range lines {
		lines[i] = cut(escapeControl(l), newLineLenMax)
	}
	return lines
}

// escapeControl escapes the control characters, the format characters (for example a change of the text
// direction) and invalid UTF-8 of s.
func escapeControl(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r < 0x80 && (r < 0x20 || r == 0x7f):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		s = s[n:]
	}
	return b.String()
}

// cut cuts s to at most n characters ("…" at the end).
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

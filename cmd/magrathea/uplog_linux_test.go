//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// testRotator is a rotator with a small limit in a new home directory; warnings counts its warnings.
func testRotator(t *testing.T, limit int64) (r *logRotator, home string, warnings *bytes.Buffer) {
	t.Helper()
	home = t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.close)
	warnings = &bytes.Buffer{}
	r = newLogRotator(d, "nebula.log", slog.New(slog.NewTextHandler(warnings, nil)))
	r.limit = limit
	t.Cleanup(r.stop)
	return r, home, warnings
}

// waitIdle waits for the end of the compression (a check then starts no new one).
func (r *logRotator) waitIdle(t *testing.T) {
	t.Helper()
	for range 500 {
		r.mu.Lock()
		busy := r.busy
		r.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the compression does not end")
}

func gunzip(t *testing.T, file string) string {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func size(t *testing.T, file string) int64 {
	t.Helper()
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// fill writes lines into the log until it has more than n bytes.
func fill(t *testing.T, file string, n int64, tag string) {
	t.Helper()
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; ; i++ {
		st, _ := f.Stat()
		if st.Size() > n {
			return
		}
		fmt.Fprintf(f, "%s line %06d\n", tag, i)
	}
}

// TestLogRotation (S-573): a writer with O_APPEND (as Nebula) writes during the checks. The log stays below the
// limit plus the growth between two checks, the old file has the newest lines from the start of a line, and after
// the truncation the next write is at offset 0 (no sparse file: the writer has O_APPEND).
func TestLogRotation(t *testing.T) {
	r, home, warnings := testRotator(t, 4096)
	log := filepath.Join(home, "nebula.log")
	w, err := os.OpenFile(log, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			fmt.Fprintf(w, "writer line %06d\n", i)
			if i%50 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	for range 30 {
		r.check()
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	r.waitIdle(t)
	// On a slow host, the log can pass 2 × the limit before the compression ends: then this warning is correct.
	for line := range strings.Lines(warnings.String()) {
		if !strings.Contains(line, "truncated without a copy: the old file is still there") {
			t.Errorf("warning: %s", line)
		}
	}
	warnings.Reset()
	// The last state: only new lines above the limit, no old file.
	must(t, os.Truncate(log, 0))
	fill(t, log, 3*4096, "last")
	r.check()
	if s := size(t, log); s != 0 {
		t.Fatalf("size after the truncation: %d", s)
	}
	if _, err := w.WriteString("after\n"); err != nil {
		t.Fatal(err)
	}
	if s := size(t, log); s != int64(len("after\n")) {
		t.Fatalf("size after the next write: %d (a writer without O_APPEND makes a sparse file)", s)
	}
	r.waitIdle(t)
	old := gunzip(t, log+".1.gz")
	if int64(len(old)) > 4096 || !strings.HasPrefix(old, "last line ") || !strings.HasSuffix(old, "\n") {
		t.Fatalf("old file: %d bytes, %.40q … %.40q", len(old), old, old[max(0, len(old)-40):])
	}
	for _, f := range []string{"nebula.log.1", "nebula.log.1.tmp", "nebula.log.1.gz.tmp"} {
		if _, err := os.Lstat(filepath.Join(home, f)); !os.IsNotExist(err) {
			t.Errorf("%s stays: %v", f, err)
		}
	}
	if warnings.Len() != 0 {
		t.Errorf("warnings: %s", warnings)
	}
}

// TestLogRotationCompressionFails: the compression fails (a directory with the name of its temporary file): the
// old file stays, there is no new copy while it is there, above 2 × the limit the log is truncated without a copy
// (one warning), and the next check after the cause compresses it.
func TestLogRotationCompressionFails(t *testing.T) {
	r, home, warnings := testRotator(t, 4096)
	log := filepath.Join(home, "nebula.log")
	if err := os.Mkdir(filepath.Join(home, "nebula.log.1.gz.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	fill(t, log, 4096, "first")
	r.check()
	r.waitIdle(t)
	if size(t, log) != 0 || size(t, log+".1") == 0 {
		t.Fatal("no rotation")
	}
	firstOld, _ := os.ReadFile(log + ".1")
	fill(t, log, 6000, "second") // above the limit, below 2 ×: wait for the compression
	r.check()
	r.waitIdle(t)
	if size(t, log) == 0 {
		t.Fatal("a new copy while the old file is there")
	}
	fill(t, log, 2*4096, "third") // above 2 ×: truncated without a copy
	r.check()
	r.waitIdle(t)
	r.check()
	r.waitIdle(t)
	if size(t, log) != 0 {
		t.Fatal("the log grows above 2 × the limit")
	}
	if b, _ := os.ReadFile(log + ".1"); !bytes.Equal(b, firstOld) {
		t.Fatal("the old file changed")
	}
	if n := strings.Count(warnings.String(), "not compressed"); n != 1 {
		t.Errorf("%d warnings of the compression: %s", n, warnings)
	}
	if !strings.Contains(warnings.String(), "truncated without a copy") {
		t.Errorf("no warning of the truncation: %s", warnings)
	}
	if err := os.Remove(filepath.Join(home, "nebula.log.1.gz.tmp")); err != nil {
		t.Fatal(err)
	}
	r.check()
	r.waitIdle(t)
	if got := gunzip(t, log+".1.gz"); got != string(firstOld) {
		t.Fatal("the old file is not compressed after the cause")
	}
	if _, err := os.Lstat(log + ".1"); !os.IsNotExist(err) {
		t.Fatal("the old file stays after the compression")
	}
}

// TestLogRotationCopyFails: the copy fails (a full disk; here a directory with the name of the temporary file of the
// copy): the truncation still occurs, with one warning.
func TestLogRotationCopyFails(t *testing.T) {
	r, home, warnings := testRotator(t, 4096)
	log := filepath.Join(home, "nebula.log")
	if err := os.Mkdir(filepath.Join(home, "nebula.log.1.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		fill(t, log, 4096, "line")
		r.check()
		if s := size(t, log); s != 0 {
			t.Fatalf("not truncated: %d bytes", s)
		}
	}
	if n := strings.Count(warnings.String(), "truncated without a copy"); n != 1 {
		t.Errorf("%d warnings: %s", n, warnings)
	}
	if _, err := os.Lstat(log + ".1"); !os.IsNotExist(err) {
		t.Error("an old file without a copy")
	}
}

// TestLogRotationHostileNames: a symbolic link, a hard link, a FIFO and a directory with the name of each file. A
// file outside does not change, a check does not block, and the log does not grow above 2 × the limit.
func TestLogRotationHostileNames(t *testing.T) {
	kinds := map[string]func(t *testing.T, target, name string){
		"symlink": func(t *testing.T, target, name string) { must(t, os.Symlink(target, name)) },
		"hardlink": func(t *testing.T, target, name string) {
			must(t, os.Link(target, name))
		},
		"fifo":      func(t *testing.T, _, name string) { must(t, syscall.Mkfifo(name, 0o600)) },
		"directory": func(t *testing.T, _, name string) { must(t, os.Mkdir(name, 0o700)) },
	}
	for _, name := range []string{"nebula.log", "nebula.log.1", "nebula.log.1.gz"} {
		for kind, mk := range kinds {
			t.Run(name+"/"+kind, func(t *testing.T) {
				r, home, warnings := testRotator(t, 4096)
				outside := filepath.Join(t.TempDir(), "secret")
				content := strings.Repeat("secret line\n", 1000) // above the limit
				must(t, os.WriteFile(outside, []byte(content), 0o600))
				mk(t, outside, filepath.Join(home, name))
				log := filepath.Join(home, "nebula.log")
				for range 3 {
					if name != "nebula.log" {
						fill(t, log, 3*4096, "line")
					}
					done := make(chan struct{})
					go func() { r.check(); close(done) }()
					select {
					case <-done:
					case <-time.After(10 * time.Second):
						t.Fatal("a check blocks")
					}
					r.waitIdle(t)
				}
				if b, err := os.ReadFile(outside); err != nil || string(b) != content {
					t.Fatalf("the file outside changed: %v", err)
				}
				if name != "nebula.log" {
					if s := size(t, log); s > 2*4096 {
						t.Fatalf("the log has %d bytes", s)
					}
				}
				t.Logf("warnings: %s", warnings)
				if n := strings.Count(warnings.String(), "level=WARN"); n > 2 {
					t.Errorf("%d warnings in 3 checks (one for each cause)", n)
				}
			})
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestNewLogLines: after a failed start of Nebula, `up` prints only the lines after the start, with the limits and
// with the control characters escaped.
func TestNewLogLines(t *testing.T) {
	home := t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	log := filepath.Join(home, "nebula.log")
	must(t, os.WriteFile(log, []byte("old run 1\nold run 2\n"), 0o640))
	from := size(t, log)
	f, err := os.OpenFile(log, os.O_WRONLY|os.O_APPEND, 0)
	must(t, err)
	fmt.Fprintf(f, "level=error msg=\"bad config\"\n\x1b]0;title\x07 \u202e evil\xff\n%s\n", strings.Repeat("x", 300))
	_ = f.Close()
	lines := d.newLogLines("nebula.log", from)
	want := []string{`level=error msg="bad config"`, `\x1b]0;title\x07 \u202e evil\xff`}
	if len(lines) != 3 || lines[0] != want[0] || lines[1] != want[1] || len([]rune(lines[2])) != newLineLenMax {
		t.Fatalf("lines %q", lines)
	}
	// Many new lines: at most 20, the newest.
	f, err = os.OpenFile(log, os.O_WRONLY|os.O_APPEND, 0)
	must(t, err)
	for i := range 100 {
		fmt.Fprintf(f, "new %d\n", i)
	}
	_ = f.Close()
	lines = d.newLogLines("nebula.log", from)
	if len(lines) != newLinesMax || lines[len(lines)-1] != "new 99" {
		t.Fatalf("lines %q", lines)
	}
	// A truncated log (a rotation): from its start.
	must(t, os.WriteFile(log, []byte("after\n"), 0o640))
	if lines = d.newLogLines("nebula.log", from); len(lines) != 1 || lines[0] != "after" {
		t.Fatalf("lines %q", lines)
	}
	// No new line: nothing.
	if lines = d.newLogLines("nebula.log", size(t, log)); len(lines) != 0 {
		t.Fatalf("lines %q", lines)
	}

	// Once for each series of failures.
	var out bytes.Buffer
	n := &upNebula{p: newUpPaths(home), d: d, out: &out}
	n.p.nebulaLog = log
	must(t, os.WriteFile(log, []byte("fail\n"), 0o640))
	n.printNewLines(0)
	n.printNewLines(0)
	if c := strings.Count(out.String(), "nebula.log: fail"); c != 1 {
		t.Fatalf("printed %d times: %q", c, out.String())
	}
}

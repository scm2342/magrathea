// Package nebulalog brings the log lines of magrathea nebula to the agent for the scope logs of the debug mode
// (question 535; plan 11, section 3, "Diagnosis data"). Nebula is its own process on Linux, the BSDs, macOS and
// Windows: it keeps its newest lines in memory and writes them into a file of its runtime folder, next to the status of
// the firewall and of the DNS (FileName, mode 0640: the group of the agent reads it). The agent reads the file when a
// debugger asks for the logs. On Android, Nebula runs in the core, and its lines go into the ring of the agent.
package nebulalog

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/replacefile"
)

// FileName is the file of the lines in the runtime folder of magrathea nebula.
const FileName = "nebula-log.txt"

// The limits: the lines in memory and in the file, and the length of a line.
const (
	Lines   = 1000
	MaxLine = 2048
)

// Every is the time between two writes of the file (only after a new line).
const Every = 5 * time.Second

// Tee is the io.Writer of the log of Nebula: it keeps the newest lines. Flush writes them into the file.
type Tee struct {
	path    string
	mu      sync.Mutex
	lines   []string
	next    int
	partial []byte
	dirty   bool
}

// NewTee returns the tee of the file at path.
func NewTee(path string) *Tee { return &Tee{path: path} }

// Write keeps the complete lines of p; a line without its newline waits for the next write.
func (t *Tee) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	data := append(t.partial, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		t.add(string(data[:i]))
		data = data[i+1:]
	}
	if len(data) > MaxLine { // a line without an end: keep it short
		data = data[:MaxLine]
	}
	t.partial = bytes.Clone(data)
	return len(p), nil
}

func (t *Tee) add(line string) {
	if len(line) > MaxLine {
		line = line[:MaxLine]
	}
	t.dirty = true
	if len(t.lines) < Lines {
		t.lines = append(t.lines, line)
		return
	}
	t.lines[t.next] = line
	t.next = (t.next + 1) % Lines
}

// Flush writes the lines into the file (a new file and a rename), when a line came since the last flush.
func (t *Tee) Flush() error {
	t.mu.Lock()
	if !t.dirty {
		t.mu.Unlock()
		return nil
	}
	var b strings.Builder
	for _, l := range append(t.lines[t.next:], t.lines[:t.next]...) {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	t.dirty = false
	t.mu.Unlock()
	if err := writeAtomic(t.path, []byte(b.String())); err != nil {
		t.mu.Lock()
		t.dirty = true // the next flush tries again
		t.mu.Unlock()
		return err
	}
	return nil
}

// Run writes the file each Every until ctx ends, and once at the end.
func (t *Tee) Run(ctx context.Context) {
	tick := time.NewTicker(Every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = t.Flush()
			return
		case <-tick.C:
			_ = t.Flush()
		}
	}
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replacefile.Replace(tmp, path)
}

// Tail returns the newest lines of the file at level or higher, at most max bytes, the oldest first, and the time of
// the file (the last write of magrathea nebula).
func Tail(path string, level slog.Level, max int) ([]byte, time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	var at time.Time
	if fi, err := os.Stat(path); err == nil {
		at = fi.ModTime()
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	var out []string
	size := 0
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if l == "" || lineLevel(l) < level {
			continue
		}
		if size+len(l)+1 > max {
			break
		}
		size += len(l) + 1
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, at, nil
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return []byte(strings.Join(out, "\n") + "\n"), at, nil
}

// lineLevel reads the level of a line of Nebula (the text format level=…, or the JSON format "level":"…"); info
// without one.
func lineLevel(l string) slog.Level {
	var name string
	if i := strings.Index(l, "level="); i >= 0 {
		name, _, _ = strings.Cut(l[i+len("level="):], " ")
	} else if i := strings.Index(l, `"level":"`); i >= 0 {
		name, _, _ = strings.Cut(l[i+len(`"level":"`):], `"`)
	}
	switch strings.ToLower(strings.Trim(name, `"`)) {
	case "debug", "trace":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error", "err", "fatal", "panic":
		return slog.LevelError
	}
	return slog.LevelInfo
}

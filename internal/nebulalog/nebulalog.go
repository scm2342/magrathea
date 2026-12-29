// Package nebulalog brings the log lines of magrathea nebula to the agent for the scope logs of the debug mode
// (question 535; plan 11, section 3, "Diagnosis data"). Nebula is its own process on Linux, the BSDs, macOS and
// Windows: it keeps its newest lines in memory and writes them into a file of its runtime folder, next to the status of
// the firewall and of the DNS (FileName, mode 0640: the group of the agent reads it). The agent reads the file when a
// debugger asks for the logs. On Android, Nebula runs in the core, and its lines go into the ring of the agent.
package nebulalog

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	// The stream file of a capture (SetStream): nil when no capture runs.
	stream    *os.File
	streamN   int64
	streamMax int64
	// ringMin is the level of the client setting log.level while a capture runs: a line under it goes only into the
	// stream file, not into the ring of the debug mode (S-652).
	ringMin slog.Level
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
	t.streamLine(line) // the whole line: the capture keeps it
	if t.stream != nil && lineLevel(line) < t.ringMin {
		return // S-652: the level debug of the capture stays out of the debug mode
	}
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

// StreamName is the file of all lines while a local diagnostic capture runs (plan 75): the tee appends each line, and
// the agent reads the new lines each second. StreamMax limits it: then the file starts again (the agent sees the cut).
const (
	StreamName = "nebula-capture.log"
	StreamMax  = 8 << 20
)

// SetStream starts (mode 0640, the group of the agent through the runtime folder) or stops the stream file; the stop
// removes it. ringMin is the level of the client setting log.level: while the stream runs, the ring of the debug mode
// keeps only the lines at that level or higher (S-652).
func (t *Tee) SetStream(on bool, ringMin slog.Level) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ringMin = ringMin
	path := filepath.Join(filepath.Dir(t.path), StreamName)
	if !on {
		if t.stream != nil {
			_ = t.stream.Close()
			t.stream = nil
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if t.stream != nil {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return err
	}
	t.stream, t.streamN = f, 0
	if t.streamMax == 0 {
		t.streamMax = StreamMax
	}
	return nil
}

// streamLine appends a line to the stream file (with the lock).
func (t *Tee) streamLine(line string) {
	if t.stream == nil {
		return
	}
	if t.streamN+int64(len(line))+1 > t.streamMax {
		if err := t.stream.Truncate(0); err != nil {
			return
		}
		// Windows: O_APPEND does not move the offset after Truncate; without the seek, the next write leaves zero bytes
		// before it. On Unix the seek has no effect (O_APPEND).
		if _, err := t.stream.Seek(0, io.SeekStart); err != nil {
			return
		}
		t.streamN = 0
	}
	n, err := t.stream.WriteString(line + "\n")
	t.streamN += int64(n)
	if err != nil {
		_ = t.stream.Close()
		t.stream = nil
	}
}

// StreamReader reads the new lines of the stream file.
type StreamReader struct {
	Path string
	off  int64
	size int64
}

// Position returns the place of the reader (to go on after a restart of the agent).
func (r *StreamReader) Position() (off, size int64) { return r.off, r.size }

// SetPosition sets the place of the reader (from Position).
func (r *StreamReader) SetPosition(off, size int64) { r.off, r.size = off, size }

// Next returns the complete lines since the last call, at most about max bytes. cut is true when the file became
// shorter since the last call (it started again: lines can be missing).
func (r *StreamReader) Next(max int) (lines []string, cut bool, err error) {
	f, err := os.Open(r.Path)
	if os.IsNotExist(err) {
		r.off, r.size = 0, 0
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if fi.Size() < r.size || fi.Size() < r.off {
		cut, r.off = true, 0
	}
	r.size = fi.Size()
	b := make([]byte, min(int64(max), fi.Size()-r.off))
	n, err := f.ReadAt(b, r.off)
	if err != nil && n < len(b) && !errors.Is(err, io.EOF) {
		return nil, cut, err
	}
	b = b[:n]
	end := bytes.LastIndexByte(b, '\n')
	if end < 0 {
		return nil, cut, nil
	}
	r.off += int64(end + 1)
	return strings.Split(string(b[:end]), "\n"), cut, nil
}

// LineLevel is the level of a line of Nebula (the text or the JSON format); info without one.
func LineLevel(l string) slog.Level { return lineLevel(l) }

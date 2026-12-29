// Package capture writes the local diagnostic capture of a device (plan 75, ADR-0103): the user starts it on the
// device for a limited time, and the agent (or the core of the Android app) writes its records into files of a folder
// that only the agent can read. Nothing of it goes to the server nodes; the user exports the file.
//
// The file is gzip with one JSON object in each line (Record). It has parts: when a part has half of the size limit,
// the next part starts, and the oldest parts go away, so that the newest records stay. The export is the parts one
// after the other (a gzip file with more members) after a record "cut" when parts went away. After a crash, Open
// repairs the last part; a capture before its end goes on in a new part, after a record "restart".
package capture

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/replacefile"
)

// The limits (plan 75 §4).
const (
	DefaultDuration = 30 * time.Minute
	MaxDuration     = 24 * time.Hour
	MaxSize         = 64 << 20 // the compressed bytes of all parts
)

// The kinds of the records.
const (
	KindHeader   = "header"   // the first record: the version, the platform, the settings
	KindLog      = "log"      // a log line of the agent or of Nebula
	KindEvent    = "event"    // a change of the underlay network
	KindSnapshot = "snapshot" // the host configuration, the tunnels, the DNS status
	KindConnect  = "connect"  // a new tunnel (plan 65)
	KindDNS      = "dns"      // a DNS query of the resolver of Magrathea
	KindMetrics  = "metrics"  // the Prometheus text
	KindRestart  = "restart"  // the agent started again during the capture
	KindCut      = "cut"      // older records went away (the size limit)
	KindEnd      = "end"      // the last record: the reason of the end
)

// ErrRunning: the export of a capture that runs. ErrNoFile: no capture file.
var (
	ErrRunning = errors.New("capture: the capture runs; stop it first")
	ErrNoFile  = errors.New("capture: there is no capture file")
)

// Record is one line of the file.
type Record struct {
	T    string          `json:"t"` // RFC 3339 with nanoseconds, UTC
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data,omitempty"`
}

// Status is the state of the capture.
type Status struct {
	Running bool
	StartMs int64
	UntilMs int64
	EndMs   int64  // 0 while it runs or without a file
	Reason  string // the reason of the end
	File    bool   // a capture file is there
	Size    int64  // the bytes of the file
	Err     string // the last error of a write
}

// meta is the state in meta.json.
type meta struct {
	StartMs int64  `json:"start_ms"`
	UntilMs int64  `json:"until_ms"`
	EndMs   int64  `json:"end_ms,omitempty"`
	Reason  string `json:"reason,omitempty"`
	First   int    `json:"first"` // the number of the oldest part
	Last    int    `json:"last"`  // the number of the newest part (0: no file)
	CutMs   int64  `json:"cut_ms,omitempty"`
}

// Capture is the capture of a folder. Its methods are safe for concurrent use.
type Capture struct {
	dir     string
	now     func() time.Time
	maxSize int64

	mu  sync.Mutex
	m   meta
	f   *os.File
	cw  *countWriter
	gz  *gzip.Writer
	err error
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

const metaFile = "meta.json"

func partName(n int) string { return fmt.Sprintf("part-%06d.jsonl.gz", n) }

// Open opens the capture of dir (made with the mode 0700 when it is not there; a link is refused). It repairs the
// last part after a crash. A capture before its end goes on; after its end, it ends now.
func Open(dir string, now func() time.Time) (*Capture, error) {
	if now == nil {
		now = time.Now
	}
	if err := ownDir(dir); err != nil {
		return nil, err
	}
	c := &Capture{dir: dir, now: now, maxSize: MaxSize}
	b, err := os.ReadFile(filepath.Join(dir, metaFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return c, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &c.m); err != nil {
		// S-661: a damaged meta (for example after a power loss) must not stop the capture calls. The capture has no
		// file; the status shows the error, and the delete or a new start removes the files.
		c.m = meta{}
		c.err = fmt.Errorf("capture: %s is damaged (%v): delete the capture", metaFile, err)
		return c, nil
	}
	if c.m.Last == 0 || c.m.EndMs != 0 {
		return c, nil
	}
	// The capture ran when the process stopped: repair the last part.
	if err := repair(filepath.Join(dir, partName(c.m.Last))); err != nil {
		return nil, err
	}
	t := now()
	if t.UnixMilli() >= c.m.UntilMs {
		if err := c.next(); err != nil {
			return nil, err
		}
		c.endLocked("the end (the agent did not run at the end)", time.UnixMilli(c.m.UntilMs))
		return c, nil
	}
	if err := c.next(); err != nil {
		return nil, err
	}
	c.writeLocked(KindRestart, map[string]string{"reason": "the agent started again; the records of a short time " +
		"before the stop can be missing"}, t)
	return c, nil
}

// ownDir makes dir with the mode 0700, and refuses a link or a file.
func ownDir(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		fi, err = os.Lstat(dir)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("capture: %s is not a folder", dir)
	}
	return os.Chmod(dir, 0o700)
}

// repair rewrites a part whose gzip stream has no end: it keeps the complete lines.
func repair(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Windows: the part must be closed before the replace (else "Access is denied"); Close can run two times.
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil { // not even a header: an empty part
		_ = f.Close()
		return os.WriteFile(path, nil, 0o600)
	}
	// S-655: the complete lines go as a stream into a new part, not through the memory.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	zw := gzip.NewWriter(tmp)
	br := bufio.NewReader(zr)
	for {
		line, rerr := readLine(br)
		if rerr == nil {
			if _, err := zw.Write(line); err != nil {
				_ = tmp.Close()
				return err
			}
			continue
		}
		if errors.Is(rerr, io.EOF) && len(line) == 0 {
			_ = tmp.Close()
			return nil // the part is complete: no change
		}
		break // a damaged end or a line without an end: the lines before it stay
	}
	err = zw.Close()
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	_ = f.Close()
	return replacefile.Replace(tmp.Name(), path)
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync() // S-661: the new meta is on the disk before the rename
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = replacefile.Replace(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

func (c *Capture) saveMeta() error {
	b, err := json.Marshal(c.m)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(c.dir, metaFile), b)
}

// running reports whether the capture runs (with the lock).
func (c *Capture) running() bool { return c.m.Last > 0 && c.m.EndMs == 0 }

// Start starts a new capture for d (0: DefaultDuration; at most MaxDuration). It deletes the file of an earlier
// capture, also of an open one. header is the data of the first record.
func (c *Capture) Start(d time.Duration, header any) error {
	if d == 0 {
		d = DefaultDuration
	}
	if d < 0 || d > MaxDuration {
		return fmt.Errorf("capture: the time must be from 1s to %s", MaxDuration)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closePart(false)
	if err := c.deleteFiles(); err != nil {
		return err
	}
	if err := ownDir(c.dir); err != nil { // "Forget network" deleted the folder
		return err
	}
	t := c.now()
	c.m = meta{StartMs: t.UnixMilli(), UntilMs: t.Add(d).UnixMilli()}
	c.err = nil
	if err := c.next(); err != nil {
		c.m = meta{}
		return err
	}
	c.writeLocked(KindHeader, header, t)
	return c.err
}

// next closes the open part and opens the next one (with the lock).
func (c *Capture) next() error {
	c.closePart(true)
	n := c.m.Last + 1
	f, err := os.OpenFile(filepath.Join(c.dir, partName(n)), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	c.f, c.cw = f, &countWriter{w: f}
	c.gz = gzip.NewWriter(c.cw)
	if c.m.First == 0 {
		c.m.First = n
	}
	c.m.Last = n
	c.dropOld()
	return c.saveMeta()
}

// dropOld deletes the oldest closed parts while they have more than half of the size limit, but keeps the newest
// closed part.
func (c *Capture) dropOld() {
	var sum int64
	sizes := map[int]int64{}
	for n := c.m.First; n < c.m.Last; n++ {
		if fi, err := os.Stat(filepath.Join(c.dir, partName(n))); err == nil {
			sizes[n] = fi.Size()
			sum += fi.Size()
		}
	}
	for c.m.First < c.m.Last-1 && sum > c.maxSize/2 {
		_ = os.Remove(filepath.Join(c.dir, partName(c.m.First)))
		sum -= sizes[c.m.First]
		c.m.First++
		c.m.CutMs = c.now().UnixMilli()
	}
}

// closePart ends the gzip stream of the open part (finish) or only closes the file (a stop of the process).
func (c *Capture) closePart(finish bool) {
	if c.f == nil {
		return
	}
	if finish {
		_ = c.gz.Close()
	}
	_ = c.f.Close()
	c.f, c.cw, c.gz = nil, nil, nil
}

func (c *Capture) deleteFiles() error {
	entries, err := os.ReadDir(c.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(c.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Record writes a record of kind while the capture runs. After the end, it ends the capture.
func (c *Capture) Record(kind string, data any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running() || c.f == nil {
		return
	}
	t := c.now()
	if t.UnixMilli() >= c.m.UntilMs {
		c.endLocked("the end", time.UnixMilli(c.m.UntilMs))
		return
	}
	c.writeLocked(kind, data, t)
}

// Running reports whether the capture runs; after its end it ends the capture.
func (c *Capture) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running() && c.now().UnixMilli() >= c.m.UntilMs {
		c.endLocked("the end", time.UnixMilli(c.m.UntilMs))
	}
	return c.running()
}

func (c *Capture) writeLocked(kind string, data any, t time.Time) {
	r := Record{T: t.UTC().Format(time.RFC3339Nano), Kind: kind}
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			raw, _ = json.Marshal(map[string]string{"error": "capture: " + err.Error()})
		}
		r.Data = raw
	}
	line, _ := json.Marshal(r)
	if len(line) >= MaxRecord {
		r.Data, _ = json.Marshal(map[string]string{"error": fmt.Sprintf("capture: a record of %d bytes", len(line))})
		line, _ = json.Marshal(r)
	}
	line = append(line, '\n')
	if _, err := c.gz.Write(line); err != nil {
		c.fail(err)
		return
	}
	if kind == KindEnd {
		return
	}
	if c.cw.n >= c.maxSize/2 {
		if err := c.next(); err != nil {
			c.fail(err)
		}
	}
}

// fail ends the capture after an error of a write (for example a full disk).
func (c *Capture) fail(err error) {
	c.err = err
	c.closePart(true)
	c.m.EndMs, c.m.Reason = c.now().UnixMilli(), "an error of a write: "+err.Error()
	_ = c.saveMeta()
}

// endLocked writes the record "end" and closes the file.
func (c *Capture) endLocked(reason string, at time.Time) {
	if c.f != nil {
		c.writeLocked(KindEnd, map[string]string{"reason": reason}, at)
	}
	c.closePart(true)
	if c.m.EndMs == 0 {
		c.m.EndMs, c.m.Reason = at.UnixMilli(), reason
	}
	_ = c.saveMeta()
}

// Stop ends the capture with reason. Without a running capture it does nothing.
func (c *Capture) Stop(reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running() {
		return nil
	}
	t := c.now()
	if t.UnixMilli() >= c.m.UntilMs {
		reason, t = "the end", time.UnixMilli(c.m.UntilMs)
	}
	c.endLocked(reason, t)
	return c.err
}

// Flush writes the buffered records into the file, so that a crash loses only the records after it.
func (c *Capture) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gz == nil {
		return nil
	}
	return c.gz.Flush()
}

// Close closes the file at a stop of the process; the capture goes on after the next Open (until its end).
func (c *Capture) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closePart(true)
}

// Delete deletes the capture file; a running capture stops first.
func (c *Capture) Delete() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closePart(true)
	c.m, c.err = meta{}, nil
	return c.deleteFiles()
}

// Status returns the state of the capture.
func (c *Capture) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running() && c.now().UnixMilli() >= c.m.UntilMs {
		c.endLocked("the end", time.UnixMilli(c.m.UntilMs))
	}
	st := Status{Running: c.running(), StartMs: c.m.StartMs, UntilMs: c.m.UntilMs, EndMs: c.m.EndMs,
		Reason: c.m.Reason, File: c.m.Last > 0}
	if c.err != nil {
		st.Err = c.err.Error()
	}
	for _, s := range c.segments() {
		st.Size += s.size
	}
	return st
}

// segment is a part of the export: generated bytes or a file.
type segment struct {
	data []byte
	path string
	size int64
}

// segments are the parts of the export (with the lock): the record "cut" when parts went away, then the parts.
func (c *Capture) segments() []segment {
	var out []segment
	if c.m.Last == 0 {
		return nil
	}
	if c.m.CutMs != 0 {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		line, _ := json.Marshal(Record{T: time.UnixMilli(c.m.CutMs).UTC().Format(time.RFC3339Nano), Kind: KindCut,
			Data: json.RawMessage(`{"reason":"the size limit: the older records are deleted"}`)})
		_, _ = zw.Write(append(line, '\n'))
		_ = zw.Close()
		out = append(out, segment{data: b.Bytes(), size: int64(b.Len())})
	}
	for n := c.m.First; n <= c.m.Last; n++ {
		p := filepath.Join(c.dir, partName(n))
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			out = append(out, segment{path: p, size: fi.Size()})
		}
	}
	return out
}

// ReadAt returns at most max bytes of the export from off, and the size of the export. Only after the end.
func (c *Capture) ReadAt(off int64, max int) ([]byte, int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running() && c.now().UnixMilli() >= c.m.UntilMs {
		c.endLocked("the end", time.UnixMilli(c.m.UntilMs))
	}
	if c.running() {
		return nil, 0, ErrRunning
	}
	segs := c.segments()
	if len(segs) == 0 {
		return nil, 0, ErrNoFile
	}
	var total int64
	for _, s := range segs {
		total += s.size
	}
	var out []byte
	pos := int64(0)
	for _, s := range segs {
		if len(out) >= max {
			break
		}
		if off >= pos+s.size {
			pos += s.size
			continue
		}
		start := max64(off-pos, 0)
		want := min(int64(max-len(out)), s.size-start)
		if s.data != nil {
			out = append(out, s.data[start:start+want]...)
		} else {
			b, err := readRange(s.path, start, want)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, b...)
		}
		pos += s.size
	}
	return out, total, nil
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func readRange(path string, off, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, n)
	m, err := f.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b[:m], nil
}

// MaxRecord is the longest record (one line of JSON): the writer replaces a longer one, and the readers refuse it
// (S-656: a crafted file must not take all memory).
const MaxRecord = 8 << 20

// errLongLine: a line is longer than MaxRecord.
var errLongLine = fmt.Errorf("capture: a line is longer than %d bytes", MaxRecord)

// readLine reads one line with its end; at the end of the data, the rest without an end and the error. A short line
// is the buffer of br: it is valid until the next read.
func readLine(br *bufio.Reader) ([]byte, error) {
	part, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return part, err
	}
	line := bytes.Clone(part)
	for {
		part, err := br.ReadSlice('\n')
		if len(line)+len(part) > MaxRecord {
			return nil, errLongLine
		}
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// Read decodes an exported file: each record, the oldest first. A file whose end is missing gives the complete
// records and io.ErrUnexpectedEOF.
func Read(r io.Reader, each func(Record) error) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	br := bufio.NewReader(zr)
	for {
		line, err := readLine(br)
		if len(line) > 0 && line[len(line)-1] == '\n' {
			var rec Record
			if jerr := json.Unmarshal(line, &rec); jerr != nil {
				return fmt.Errorf("capture: a line is not a record: %w", jerr)
			}
			if cerr := each(rec); cerr != nil {
				return cerr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

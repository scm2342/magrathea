package capture

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// openT opens a capture that the test closes at its end (Windows can not delete an open file).
func openT(t *testing.T, dir string, now func() time.Time) (*Capture, error) {
	t.Helper()
	c, err := Open(dir, now)
	if c != nil {
		t.Cleanup(c.Close)
	}
	return c, err
}

func newClock() *clock { return &clock{t: time.Unix(1767225600, 0)} }

// export reads the whole file of a stopped capture through ReadAt, as the local API does.
func export(t *testing.T, c *Capture) []byte {
	t.Helper()
	var out []byte
	for {
		b, total, err := c.ReadAt(int64(len(out)), 1000)
		if err != nil {
			t.Fatalf("ReadAt: %v", err)
		}
		out = append(out, b...)
		if int64(len(out)) >= total {
			return out
		}
		if len(b) == 0 {
			t.Fatalf("ReadAt: no progress at %d of %d", len(out), total)
		}
	}
}

// records decodes the exported file (more gzip members, JSON lines).
func records(t *testing.T, b []byte) []Record {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var out []Record
	s := bufio.NewScanner(zr)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		var r Record
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			t.Fatalf("line %q: %v", s.Text(), err)
		}
		out = append(out, r)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func kinds(rs []Record) string {
	var k []string
	for _, r := range rs {
		k = append(k, r.Kind)
	}
	return strings.Join(k, ",")
}

func TestCaptureStartRecordStop(t *testing.T) {
	clk := newClock()
	c, err := openT(t, t.TempDir(), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); st.Running || st.File {
		t.Fatalf("a new capture: %+v", st)
	}
	if err := c.Start(30*time.Minute, map[string]string{"version": "test"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadAt(0, 10); !errors.Is(err, ErrRunning) {
		t.Fatalf("an export while it runs: %v", err)
	}
	c.Record(KindLog, map[string]string{"line": "one"})
	clk.t = clk.t.Add(time.Second)
	c.Record(KindEvent, map[string]string{"event": "up"})
	st := c.Status()
	if !st.Running || st.UntilMs != clk.t.Add(-time.Second).Add(30*time.Minute).UnixMilli() {
		t.Fatalf("running: %+v", st)
	}
	if err := c.Stop("the user"); err != nil {
		t.Fatal(err)
	}
	c.Record(KindLog, map[string]string{"line": "after the stop"})
	rs := records(t, export(t, c))
	if got := kinds(rs); got != "header,log,event,end" {
		t.Fatalf("kinds %s", got)
	}
	if rs[3].Data == nil || !strings.Contains(string(rs[3].Data), "the user") {
		t.Fatalf("end %s", rs[3].Data)
	}
	if st := c.Status(); st.Running || !st.File || st.EndMs == 0 || st.Size == 0 {
		t.Fatalf("after the stop: %+v", st)
	}
}

func TestCaptureLimits(t *testing.T) {
	c, err := openT(t, t.TempDir(), newClock().now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{-time.Second, MaxDuration + time.Second} {
		if err := c.Start(d, nil); err == nil {
			t.Errorf("Start(%v) passed", d)
		}
	}
	if err := c.Start(0, nil); err != nil { // 0: the default
		t.Fatal(err)
	}
	if st := c.Status(); st.UntilMs-st.StartMs != DefaultDuration.Milliseconds() {
		t.Fatalf("the default time: %+v", st)
	}
}

// TestCaptureEnd: a record after the end stops the capture with the reason "the end".
func TestCaptureEnd(t *testing.T) {
	clk := newClock()
	c, _ := openT(t, t.TempDir(), clk.now)
	if err := c.Start(time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(2 * time.Minute)
	c.Record(KindLog, map[string]string{"line": "late"})
	if c.Status().Running {
		t.Fatal("still running after the end")
	}
	rs := records(t, export(t, c))
	if got := kinds(rs); got != "header,end" {
		t.Fatalf("kinds %s", got)
	}
}

// TestCaptureRotation: the parts rotate; the file stays under the size limit and keeps the newest records, with a
// record "cut" at the start of the oldest part that stays.
func TestCaptureRotation(t *testing.T) {
	dir := t.TempDir()
	c, _ := openT(t, dir, newClock().now)
	c.maxSize = 1 << 20 // the deflate buffer (about 64 KiB of input) is small against it
	if err := c.Start(time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	const n = 10000
	for i := 0; i < n; i++ {
		var line strings.Builder
		for j := 0; j < 4; j++ { // hex of hashes: compresses badly
			fmt.Fprintf(&line, "%x", sha256.Sum256([]byte(fmt.Sprint(i, j))))
		}
		c.Record(KindLog, map[string]any{"n": i, "line": line.String()})
	}
	_ = c.Stop("the user")
	b := export(t, c)
	if int64(len(b)) > c.maxSize+c.maxSize/10 {
		t.Fatalf("the file has %d bytes, the limit is %d", len(b), c.maxSize)
	}
	rs := records(t, b)
	if rs[0].Kind != KindCut {
		t.Fatalf("the first record is %s, not cut", rs[0].Kind)
	}
	last := rs[len(rs)-2]
	var d struct{ N int }
	_ = json.Unmarshal(last.Data, &d)
	if last.Kind != KindLog || d.N != n-1 || rs[len(rs)-1].Kind != KindEnd {
		t.Fatalf("the newest records are missing: %s %s", last.Kind, last.Data)
	}
	parts, _ := filepath.Glob(filepath.Join(dir, "part-*.jsonl.gz"))
	if len(parts) > 2 {
		t.Fatalf("%d parts", len(parts))
	}
}

// TestCaptureCrash: after a crash (no close of the gzip stream), Open repairs the part. A capture before its end goes
// on in a new part, with a record "restart".
func TestCaptureCrash(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	c, _ := openT(t, dir, clk.now)
	if err := c.Start(time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	c.Record(KindLog, map[string]string{"line": "before the crash"})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	c.Record(KindLog, map[string]string{"line": "not flushed"})
	c.abandon() // the process ends without a close

	clk.t = clk.t.Add(time.Minute)
	c2, err := openT(t, dir, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Status().Running {
		t.Fatal("the capture does not go on after the restart")
	}
	c2.Record(KindLog, map[string]string{"line": "after the restart"})
	_ = c2.Stop("the user")
	rs := records(t, export(t, c2))
	if got := kinds(rs); got != "header,log,restart,log,end" {
		t.Fatalf("kinds %s", got)
	}

	// After the end: the restart ends the capture.
	dir2 := t.TempDir()
	c3, _ := openT(t, dir2, clk.now)
	_ = c3.Start(time.Minute, nil)
	_ = c3.Flush()
	c3.abandon()
	clk.t = clk.t.Add(time.Hour)
	c4, err := openT(t, dir2, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if st := c4.Status(); st.Running || !st.File {
		t.Fatalf("after the end: %+v", st)
	}
	if got := kinds(records(t, export(t, c4))); got != "header,end" {
		t.Fatalf("kinds %s", got)
	}
}

func TestCaptureDeleteAndRestart(t *testing.T) {
	dir := t.TempDir()
	c, _ := openT(t, dir, newClock().now)
	_ = c.Start(time.Hour, nil)
	c.Record(KindLog, map[string]string{"line": "old"})
	// A new start replaces the open capture.
	if err := c.Start(time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	_ = c.Stop("the user")
	if got := kinds(records(t, export(t, c))); got != "header,end" {
		t.Fatalf("kinds %s", got)
	}
	if err := c.Delete(); err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); st.File || st.Running {
		t.Fatalf("after the delete: %+v", st)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("files after the delete: %v", left)
	}
	if _, _, err := c.ReadAt(0, 10); !errors.Is(err, ErrNoFile) {
		t.Fatalf("an export without a file: %v", err)
	}
	// "Forget network" deletes the folder; a later start makes it again (the writer of the Android core stays open).
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(time.Hour, nil); err != nil {
		t.Fatalf("a start after the folder went away: %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || (os.PathSeparator == '/' && fi.Mode().Perm() != 0o700) {
		t.Fatalf("the folder after the start: %v %v", fi, err)
	}
}

// TestCaptureDamagedMeta (S-661): a damaged meta.json (for example a power loss) does not stop the capture calls:
// Open gives a capture without a file and the error in the status; the delete removes the files; a start works.
func TestCaptureDamagedMeta(t *testing.T) {
	dir := t.TempDir()
	c, _ := openT(t, dir, newClock().now)
	_ = c.Start(time.Hour, nil)
	c.Close()
	if err := os.WriteFile(filepath.Join(dir, metaFile), []byte("{\"first\":1,\"la"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openT(t, dir, newClock().now)
	if err != nil {
		t.Fatalf("Open with a damaged meta: %v", err)
	}
	if st := c.Status(); st.File || st.Running || !strings.Contains(st.Err, metaFile) {
		t.Fatalf("the status with a damaged meta: %+v", st)
	}
	if err := c.Delete(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files after the delete: %v", left)
	}
	if st := c.Status(); st.Err != "" {
		t.Fatalf("the error after the delete: %+v", st)
	}
	if err := c.Start(time.Hour, nil); err != nil {
		t.Fatal(err)
	}
}

// TestCaptureFileMode: the folder and the files are only for the user of the agent.
func TestCaptureFileMode(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("Unix modes")
	}
	dir := filepath.Join(t.TempDir(), "capture")
	c, err := openT(t, dir, newClock().now)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Start(time.Hour, nil)
	_ = c.Stop("the user")
	err = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has the mode %v", p, fi.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A link instead of the folder is refused.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := openT(t, link, newClock().now); err == nil {
		t.Fatal("Open took a link")
	}
}

// abandon closes the file without the end of the gzip stream, as a crash of the process.
func (c *Capture) abandon() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closePart(false)
}

// TestRead: Read gives each record; a cut file gives the complete records and an error.
func TestRead(t *testing.T) {
	c, _ := openT(t, t.TempDir(), newClock().now)
	_ = c.Start(time.Hour, nil)
	for i := 0; i < 100; i++ {
		c.Record(KindLog, map[string]int{"n": i})
	}
	_ = c.Stop("the user")
	b := export(t, c)
	var n int
	if err := Read(bytes.NewReader(b), func(Record) error { n++; return nil }); err != nil || n != 102 {
		t.Fatalf("%d records, %v", n, err)
	}
	n = 0
	err := Read(bytes.NewReader(b[:len(b)-10]), func(Record) error { n++; return nil })
	if err == nil || n == 0 {
		t.Fatalf("a cut file: %d records, %v", n, err)
	}
}

// TestReadLongLine (S-656, SR-2026-12-29b): a crafted file with a very long line (a small gzip) gives an error after
// MaxRecord bytes, and does not take all memory.
func TestReadLongLine(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(`{"t":"x","kind":"log"}` + "\n"))
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	for range 256 {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	before := ms.TotalAlloc
	n := 0
	err := Read(bytes.NewReader(b.Bytes()), func(Record) error { n++; return nil })
	runtime.ReadMemStats(&ms)
	if err == nil || n != 1 {
		t.Fatalf("a line of 256 MiB: %d records, %v", n, err)
	}
	if got := ms.TotalAlloc - before; got > 8*MaxRecord {
		t.Errorf("the read allocated %d MiB", got>>20)
	}
}

// TestRepairStream (S-655, SR-2026-12-29b): the repair of a damaged part after a crash reads and writes the lines as a
// stream; a part with much compressed data does not need its whole content in memory.
func TestRepairStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), partName(1))
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	line := []byte(`{"t":"x","kind":"log","data":{"line":"` + strings.Repeat("a", 1000) + `"}}` + "\n")
	for range 128 << 10 { // 128 MiB of lines
		_, _ = zw.Write(line)
	}
	_ = zw.Flush()
	damaged := append(bytes.Clone(b.Bytes()), 0x00) // the process stopped: no gzip end
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	before := ms.TotalAlloc
	if err := repair(path); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&ms)
	if got := ms.TotalAlloc - before; got > 32<<20 {
		t.Errorf("the repair allocated %d MiB", got>>20)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	if err := Read(f, func(Record) error { n++; return nil }); err != nil || n != 128<<10 {
		t.Fatalf("after the repair: %d records, %v", n, err)
	}
}

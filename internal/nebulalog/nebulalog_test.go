package nebulalog

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestTee (question 535): magrathea nebula keeps its newest log lines and writes them into a file of its runtime
// folder; the agent reads them for the scope logs of the debug mode, filtered by the level and limited in size.
func TestTee(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	tee := NewTee(path)
	// A line in two writes, the text format and the JSON format of Nebula.
	_, _ = tee.Write([]byte("time=1 level=info msg=\"Handshake message sent\" vpnAddrs=[10.87.0.1]\ntime=2 level=err"))
	_, _ = tee.Write([]byte("or msg=\"Failed to send handshake message\"\n"))
	_, _ = tee.Write([]byte(`{"level":"debug","msg":"a debug line","time":"3"}` + "\n"))
	_, _ = tee.Write([]byte(`{"level":"warn","msg":"a warning","time":"4"}` + "\n"))
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a file before the flush")
	}
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	// The mode 0640 on Unix; Windows has no such mode bits (the ACL of the folder protects the file).
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640) {
		t.Fatalf("the file: %v %v", fi, err)
	}
	all, _, err := Tail(path, slog.LevelDebug, 1<<20)
	if err != nil || strings.Count(string(all), "\n") != 4 {
		t.Fatalf("all: %q %v", all, err)
	}
	info, _, _ := Tail(path, slog.LevelInfo, 1<<20)
	if strings.Contains(string(info), "a debug line") || !strings.Contains(string(info), "Handshake message sent") {
		t.Errorf("info: %q", info)
	}
	errs, _, _ := Tail(path, slog.LevelError, 1<<20)
	if got := strings.TrimSpace(string(errs)); !strings.HasPrefix(got, "time=2 level=error") || strings.Contains(got, "\n") {
		t.Errorf("error: %q", errs)
	}
	small, _, _ := Tail(path, slog.LevelDebug, 60)
	if len(small) > 60 || !strings.Contains(string(small), "a warning") {
		t.Errorf("the size limit: %q", small)
	}
	if _, _, err := Tail(filepath.Join(t.TempDir(), "none"), slog.LevelInfo, 100); !os.IsNotExist(err) {
		t.Errorf("no file: %v", err)
	}
}

// TestTeeBounds: the tee keeps at most Lines lines of at most MaxLine bytes; a flush without a change writes nothing.
func TestTeeBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	tee := NewTee(path)
	for i := range Lines + 5 {
		_, _ = tee.Write([]byte("level=info n=" + strings.Repeat("x", i%3) + "\n"))
	}
	_, _ = tee.Write([]byte("level=info long=" + strings.Repeat("y", 3*MaxLine) + "\n"))
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != Lines || len(lines[len(lines)-1]) > MaxLine {
		t.Fatalf("%d lines, the last %d bytes", len(lines), len(lines[len(lines)-1]))
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); !fi.ModTime().Equal(old) {
		t.Error("a flush without a change wrote the file")
	}
	// A partial line without a newline waits; Tail gives the time of the file.
	_, _ = tee.Write([]byte("level=info partial"))
	_ = tee.Flush()
	if b, at, _ := Tail(path, slog.LevelDebug, 1<<20); strings.Contains(string(b), "partial") || at.IsZero() {
		t.Error("a partial line")
	}
}

// TestFlushFailedStaysDirty: a write that fails (on Windows: a reader has the file open during the rename) keeps the
// lines for the next flush.
func TestFlushFailedStaysDirty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	path := filepath.Join(dir, "nebula.log")
	tee := NewTee(path)
	if _, err := tee.Write([]byte("a line\n")); err != nil {
		t.Fatal(err)
	}
	if err := tee.Flush(); err == nil {
		t.Fatal("the flush into a missing folder succeeded")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "a line\n" {
		t.Fatalf("the file after the second flush: %q, %v", b, err)
	}
}

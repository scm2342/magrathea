package nebulalog

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestStream (plan 75 step c): while a capture runs, the tee appends each line to the stream file; the reader gives
// the new complete lines once; a cut file (the size limit) is reported; the stop removes the file.
func TestStream(t *testing.T) {
	dir := t.TempDir()
	tee := NewTee(filepath.Join(dir, FileName))
	r := &StreamReader{Path: filepath.Join(dir, StreamName)}
	if lines, cut, err := r.Next(1 << 20); err != nil || len(lines) != 0 || cut {
		t.Fatalf("without a stream: %v %v %v", lines, cut, err)
	}
	_, _ = tee.Write([]byte("before the stream\n"))
	if err := tee.SetStream(true, slog.LevelDebug); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tee.SetStream(false, slog.LevelInfo) }) // Windows can not delete an open file
	_, _ = tee.Write([]byte("level=debug msg=one\nlevel=info msg=tw"))
	lines, _, err := r.Next(1 << 20)
	if err != nil || strings.Join(lines, "|") != "level=debug msg=one" {
		t.Fatalf("first: %q %v", lines, err)
	}
	_, _ = tee.Write([]byte("o\n"))
	if lines, _, _ = r.Next(1 << 20); strings.Join(lines, "|") != "level=info msg=two" {
		t.Fatalf("second: %q", lines)
	}
	if fi, err := os.Stat(r.Path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640) {
		t.Fatalf("the stream file: %v %v", fi, err)
	}
	// The size limit: the file starts again; the reader reports the cut.
	tee.streamMax = 64
	_, _ = tee.Write([]byte(strings.Repeat("x", 80) + "\nafter the cut\n"))
	lines, cut, _ := r.Next(1 << 20)
	if !cut || strings.Join(lines, "|") != "after the cut" {
		t.Fatalf("after the cut: %q %v", lines, cut)
	}
	if err := tee.SetStream(false, slog.LevelDebug); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.Path); !os.IsNotExist(err) {
		t.Fatalf("the stream file after the stop: %v", err)
	}
	if l := LineLevel("level=debug msg=x"); l.String() != "DEBUG" {
		t.Fatalf("the level: %s", l)
	}
}

// TestStreamRingLevel (S-652, SR-2026-12-29b): during a capture, Nebula logs at the level debug, but the lines under
// the level of the client setting log.level go only into the stream file, not into the ring of the debug mode.
func TestStreamRingLevel(t *testing.T) {
	dir := t.TempDir()
	tee := NewTee(filepath.Join(dir, FileName))
	if err := tee.SetStream(true, slog.LevelInfo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tee.SetStream(false, slog.LevelInfo) }) // Windows can not delete an open file
	_, _ = tee.Write([]byte("level=debug msg=\"dropped packet\" udpAddr=192.0.2.7:4242\nlevel=info msg=handshake\n"))
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	ring, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ring), "dropped packet") || !strings.Contains(string(ring), "handshake") {
		t.Errorf("the ring of the debug mode: %q", ring)
	}
	lines, _, _ := (&StreamReader{Path: filepath.Join(dir, StreamName)}).Next(1 << 20)
	if strings.Join(lines, "|") != "level=debug msg=\"dropped packet\" udpAddr=192.0.2.7:4242|level=info msg=handshake" {
		t.Errorf("the stream file: %q", lines)
	}
}

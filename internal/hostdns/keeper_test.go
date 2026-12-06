package hostdns

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDirKeeper (plan 51 §2): the keeper of macOS writes the file of the zone from dns.json and removes it when
// Nebula stops (the overlay addresses do not answer then).
func TestDirKeeper(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "dns.json")
	k := &DirKeeper{Path: path, Dir: filepath.Join(base, "resolver"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Interval: 10 * time.Millisecond}
	if changed, err := k.Step(); err != nil || changed {
		t.Fatalf("no dns.json: %v %v", changed, err)
	}
	if err := os.WriteFile(path, split("home.internal", "100.64.0.5").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { k.Run(ctx); close(done) }()
	file := filepath.Join(k.Dir, "home.internal")
	for i := 0; ; i++ {
		if _, err := os.Stat(file); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("no file of the zone")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the file stays after the stop: %v", err)
	}
}

package hostdns

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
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

// TestDirKeeperPortHolder (S-181): the file of the zone only while the agent (the owner of dns.json) holds the stub
// port on each overlay address; another user on the port removes it.
func TestDirKeeperPortHolder(t *testing.T) {
	notWindows(t)
	base := t.TempDir()
	path := filepath.Join(base, "dns.json")
	if err := os.WriteFile(path, split("home.internal", "100.64.0.5").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	agent, _ := fileOwner(fi)
	var holders []uint32
	k := &DirKeeper{Path: path, Dir: filepath.Join(base, "resolver"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Holders: func(addr string, port int) ([]uint32, error) {
			if addr != "100.64.0.5" || port != zone.StubPort {
				t.Errorf("holders of %s %d", addr, port)
			}
			return holders, nil
		}}
	file := filepath.Join(k.Dir, "home.internal")
	exists := func() bool { _, err := os.Stat(file); return err == nil }
	if _, err := k.Step(); err == nil || exists() {
		t.Errorf("no socket: %v, file %v", err, exists())
	}
	holders = []uint32{agent, agent}
	if _, err := k.Step(); err != nil || !exists() {
		t.Errorf("the agent holds the port: %v, file %v", err, exists())
	}
	holders = []uint32{agent, agent + 1}
	if _, err := k.Step(); err == nil || !strings.Contains(err.Error(), "another user") || exists() {
		t.Errorf("another user holds the port: %v, file %v", err, exists())
	}
}

// TestLsof (S-181): the arguments and the output of lsof.
func TestLsof(t *testing.T) {
	got := strings.Join(lsofArgs("fd00::5", 15353), " ")
	if want := "-nP -Fu -sTCP:LISTEN -iUDP@[fd00::5]:15353 -iTCP@[fd00::5]:15353"; got != want {
		t.Errorf("args %q", got)
	}
	if u := parseLsofUIDs([]byte("p12\nu281\np40\nu501\n")); len(u) != 2 || u[0] != 281 || u[1] != 501 {
		t.Errorf("uids %v", u)
	}
}

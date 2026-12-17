package agent

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/localapi"
)

// fakeNebula serves the control socket of Nebula with the command reload, and counts the reloads.
func fakeNebula(t *testing.T, ctx context.Context, path string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	reg := commands.New()
	reg.Register(&commands.Command{Name: commands.Reload, ShortDescription: "reload", JSONOnly: true,
		Run: func(any, []string) (commands.Result, error) { n.Add(1); return commands.Result{}, nil }})
	srv := localapi.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), reg)
	if err := srv.Rebind(ctx, path, localapi.OwnerOnly()); err != nil {
		t.Fatal(err)
	}
	return &n
}

// TestReloadWhenNebulaAnswers: a generation written while Nebula starts (its control socket does not listen yet)
// must reach Nebula: the agent reloads it when the socket answers. Before, Nebula kept the configuration that it
// read at the start, without the newer firewall (VM test resilience-single: ping to db timed out).
func TestReloadWhenNebulaAnswers(t *testing.T) {
	windowsLater(t, "e", "the generation store and the control socket of Nebula")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(t.TempDir(), "neb.sock")
	a := New(Options{Dir: t.TempDir(), NebulaSocket: sock, Log: quiet})
	if a.reloadNebula() {
		t.Fatal("reload without Nebula")
	}
	go a.keepReloaded(ctx, 20*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	reloads := fakeNebula(t, ctx, sock)
	deadline := time.Now().Add(5 * time.Second)
	for reloads.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no reload after Nebula answered")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Once done, no more reloads.
	time.Sleep(200 * time.Millisecond)
	if got := reloads.Load(); got != 1 {
		t.Errorf("%d reloads, want 1", got)
	}
}

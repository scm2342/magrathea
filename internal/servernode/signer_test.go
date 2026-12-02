package servernode

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/signer"
)

// TestRunWithSigner (F12 of plan 30, ADR-0049): the keys of a node move into the encrypted store of the signer;
// the node runs with the socket of the signer, without key files, and the CA rotation goes through the socket.
func TestRunWithSigner(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Init(ctx, InitOptions{Dir: dir, Logger: log,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr}, NebulaSocket: filepath.Join(dir, "neb.sock")}}); err != nil {
		t.Fatal(err)
	}
	sdir := t.TempDir()
	wrap := make([]byte, 32)
	_, _ = rand.Read(wrap)
	_ = os.MkdirAll(filepath.Join(sdir, "keys"), 0o700)
	store, err := keystore.New(filepath.Join(sdir, "keys"), wrap)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := signer.Import(filepath.Join(dir, "keys"), store); err != nil || n == 0 {
		t.Fatalf("import: %d %v", n, err)
	}
	for _, f := range []string{"node.key", "vote.key", "ca.key"} {
		if _, err := os.Stat(filepath.Join(dir, "keys", f)); err == nil {
			t.Fatalf("%s is still in the data directory of the node", f)
		}
	}
	keys, err := signer.NewLocal(store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	sock := filepath.Join(sdir, "signer.sock")
	go func() { _ = signer.Serve(sctx, sock, keys, filepath.Join(sdir, "issued.log"), nil) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- RunWith(rctx, dir, RunOptions{Logger: log, SignerSocket: sock, CARotateBefore: 3 * 365 * 24 * time.Hour})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	// The CA rotation through the socket: the manifest gets the next CA, the signer has its files.
	deadline := time.Now().Add(60 * time.Second)
	for {
		next := newestManifestNext(t, dir)
		if len(next) > 0 && store.Exists("ca-next.crt") {
			b, _ := store.Read("ca-next.crt")
			if !bytes.Equal(b, next) {
				t.Fatal("the next CA of the signer is not the one of the manifest")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no CA rotation through the signer")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

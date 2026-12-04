package servernode

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestCARotationRun (F11 of plan 30, ADR-0047): a node whose newest CA ends within the rotation time proposes a
// new CA; as the only voter, the manifest has it at once; the key files follow the manifest, also after a restart.
func TestCARotationRun(t *testing.T) {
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
	opts := RunOptions{Logger: log, CARotateBefore: 3 * 365 * 24 * time.Hour, CAOverlap: 2 * time.Second}
	run := func(check func() bool) bool {
		rctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- RunWith(rctx, dir, opts) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run: %v", err)
			}
		}()
		deadline := time.Now().Add(3 * time.Minute) // E-05: the rounds under the load of check
		for time.Now().Before(deadline) {
			if check() {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}
	next := func() ([]byte, []byte) {
		pem, _ := os.ReadFile(filepath.Join(dir, "keys", "ca-next.crt"))
		return pem, newestManifestNext(t, dir)
	}
	var seen time.Time
	if !run(func() bool {
		file, inManifest := next()
		if file == nil || !bytes.Equal(file, inManifest) {
			return false
		}
		if seen.IsZero() {
			seen = time.Now()
		}
		return time.Since(seen) > 2*time.Second // the rest of the round: no new proposal
	}) {
		t.Fatal("no next CA in the manifest and in keys/ca-next.crt")
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "ca-proposed.crt")); err == nil {
		t.Error("keys/ca-proposed.crt is there: a new proposal while the current CA is valid")
	}
	if fi, err := os.Stat(filepath.Join(dir, "keys", "ca-next.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("keys/ca-next.key: %v", err)
	}
	// A restart with both CAs.
	before, _ := next()
	start := time.Now()
	if !run(func() bool { return time.Since(start) > 3*time.Second }) {
		t.Fatal("no restart")
	}
	if after, _ := next(); !bytes.Equal(before, after) {
		t.Error("the next CA changed after the restart")
	}
}

// newestManifestNext reads the next CA of the node in the newest manifest of the state of dir.
func newestManifestNext(t *testing.T, dir string) []byte {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return nil
	}
	defer db.Close()
	var raw []byte
	if err := db.QueryRow(`SELECT signed FROM manifests ORDER BY version DESC LIMIT 1`).Scan(&raw); err != nil {
		return nil
	}
	s := &signv1.Signed{}
	m := &signv1.Manifest{}
	if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), m) != nil {
		return nil
	}
	return m.GetNodes()[0].GetNextCaCertificate()
}

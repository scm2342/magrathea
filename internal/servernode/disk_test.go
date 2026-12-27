package servernode

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestDiskMetrics (S-592): the size of the data directory with its folders, and the free space of its file system.
func TestDiskMetrics(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "raft", "snapshots"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]int{"state.db": 5000, "raft/snapshots/one": 300} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(&diskCollector{dir: dir, log: slog.New(slog.DiscardHandler)})
	all, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, m := range all {
		got[m.GetName()] = m.GetMetric()[0].GetGauge().GetValue()
	}
	if got["magrathea_state_bytes"] != 5300 {
		t.Errorf("magrathea_state_bytes %v, want 5300", got["magrathea_state_bytes"])
	}
	free, size := got["magrathea_state_free_bytes"], got["magrathea_state_disk_bytes"]
	if size <= 0 || free <= 0 || free > size {
		t.Errorf("free %v of %v", free, size)
	}
}

package servernode

import (
	"io/fs"
	"log/slog"
	"path/filepath"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	stateBytesDesc = prometheus.NewDesc("magrathea_state_bytes",
		"Size of the files in the data directory of the node (the state, its checkpoints and the Raft log).", nil, nil)
	stateFreeDesc = prometheus.NewDesc("magrathea_state_free_bytes",
		"Free space for the node on the file system of its data directory.", nil, nil)
	stateDiskDesc = prometheus.NewDesc("magrathea_state_disk_bytes",
		"Size of the file system of the data directory of the node.", nil, nil)
)

// diskCollector gives the size of the data directory and the free space of its file system (S-592): a full disk stops
// the state machine, on all voters at approximately the same time.
type diskCollector struct {
	dir string
	log *slog.Logger
}

func (c *diskCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- stateBytesDesc
	ch <- stateFreeDesc
	ch <- stateDiskDesc
}

func (c *diskCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v uint64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(v))
	}
	gauge(stateBytesDesc, dirSize(c.dir))
	free, size, err := diskSpace(c.dir)
	if err != nil {
		c.log.Debug("free space of the data directory", "error", err)
		return
	}
	gauge(stateFreeDesc, free)
	gauge(stateDiskDesc, size)
}

// dirSize is the size of all files below dir. A file that goes away during the walk (a checkpoint) does not count.
func dirSize(dir string) uint64 {
	var sum uint64
	_ = filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return nil //nolint:nilerr // the other files count
		}
		if i, err := e.Info(); err == nil && i.Size() > 0 {
			sum += uint64(i.Size()) //nolint:gosec // not negative
		}
		return nil
	})
	return sum
}

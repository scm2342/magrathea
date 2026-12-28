package raftnode

import (
	"os"
	"strconv"
	"time"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
)

// Collector returns the Raft metrics of plans/12: leader, term, indexes, voters, quorum and the time since the last
// contact with the leader.
func (n *Node) Collector() prometheus.Collector { return &collector{n} }

type collector struct{ n *Node }

var (
	descLeader  = prometheus.NewDesc("magrathea_raft_leader", "1 if this node is the Raft leader.", nil, nil)
	descQuorum  = prometheus.NewDesc("magrathea_raft_quorum", "1 if the node knows a leader (the cluster has quorum).", nil, nil)
	descTerm    = prometheus.NewDesc("magrathea_raft_term", "Current Raft term.", nil, nil)
	descCommit  = prometheus.NewDesc("magrathea_raft_commit_index", "Raft commit index.", nil, nil)
	descApplied = prometheus.NewDesc("magrathea_raft_applied_index", "Raft index applied to the state machine.", nil, nil)
	descLast    = prometheus.NewDesc("magrathea_raft_last_log_index", "Last index in the Raft log.", nil, nil)
	descVoters  = prometheus.NewDesc("magrathea_raft_voters", "Voters in the Raft configuration.", nil, nil)
	descContact = prometheus.NewDesc("magrathea_raft_last_contact_seconds",
		"Seconds since the last contact with the leader (0 on the leader; -1: never).", nil, nil)
	descCheckpoint = prometheus.NewDesc("magrathea_raft_checkpoint_seconds",
		"Duration of the last checkpoint of the state: copy (no entry applies in this time) and hash.", []string{"part"}, nil)
	descCheckpointIndex = prometheus.NewDesc("magrathea_raft_checkpoint_index", "Raft index of the newest checkpoint of the state (0: none).", nil, nil)
	descCheckpointAt    = prometheus.NewDesc("magrathea_raft_checkpoint_timestamp_seconds", "Time of the newest checkpoint of the state.", nil, nil)
	descCheckpointFails = prometheus.NewDesc("magrathea_raft_checkpoint_failures_total", "Failed checkpoints of the state since the start.", nil, nil)
	descRefused         = prometheus.NewDesc("magrathea_raft_snapshot_refused_total",
		"Snapshots of other nodes that this node refused since the start (the log has the reason).", nil, nil)
	descStopped = prometheus.NewDesc("magrathea_fsm_stopped", "1 if the state machine stopped after a fatal error.", nil, nil)
)

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descLeader, descQuorum, descTerm, descCommit, descApplied, descLast,
		descVoters, descContact, descStopped, descCheckpoint,
		descCheckpointIndex, descCheckpointAt, descCheckpointFails, descRefused} {
		ch <- d
	}
}

func gauge(ch chan<- prometheus.Metric, d *prometheus.Desc, v float64) {
	ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v)
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	r := c.n.raft
	stats := r.Stats()
	num := func(k string) float64 {
		v, _ := strconv.ParseUint(stats[k], 10, 64)
		return float64(v)
	}
	leader := r.State() == raft.Leader
	addr, _ := r.LeaderWithID()
	gauge(ch, descLeader, b2f(leader))
	gauge(ch, descQuorum, b2f(addr != ""))
	gauge(ch, descTerm, num("term"))
	gauge(ch, descCommit, num("commit_index"))
	gauge(ch, descApplied, num("applied_index"))
	gauge(ch, descLast, num("last_log_index"))
	voters := 0
	if f := r.GetConfiguration(); f.Error() == nil {
		for _, s := range f.Configuration().Servers {
			if s.Suffrage == raft.Voter {
				voters++
			}
		}
	}
	gauge(ch, descVoters, float64(voters))
	contact := -1.0
	switch {
	case leader:
		contact = 0
	default:
		if t := r.LastContact(); !t.IsZero() {
			contact = time.Since(t).Seconds()
		}
	}
	gauge(ch, descContact, contact)
	gauge(ch, descStopped, b2f(c.n.Err() != nil))
	ad := c.n.adapter
	ch <- prometheus.MustNewConstMetric(descCheckpointFails, prometheus.CounterValue, float64(ad.failures.Load()))
	ch <- prometheus.MustNewConstMetric(descRefused, prometheus.CounterValue, float64(ad.refused.Load()))
	newest := uint64(0)
	if cps, err := ad.checkpoints(); err == nil && len(cps) > 0 {
		newest = cps[len(cps)-1]
		if i, err := os.Stat(ad.checkpointFile(newest)); err == nil {
			gauge(ch, descCheckpointAt, float64(i.ModTime().Unix()))
		}
	}
	gauge(ch, descCheckpointIndex, float64(newest))
	for part, d := range map[string]int64{"copy": c.n.adapter.copyTime.Load(), "hash": c.n.adapter.hashTime.Load()} {
		if d > 0 { // none since the start: no value
			ch <- prometheus.MustNewConstMetric(descCheckpoint, prometheus.GaugeValue, time.Duration(d).Seconds(), part)
		}
	}
}

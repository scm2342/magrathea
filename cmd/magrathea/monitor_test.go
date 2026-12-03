//go:build !magrathea_agent

package main

import (
	"strings"
	"testing"
)

// TestMergeMetrics: the metrics of the nodes get the label node; magrathea_monitor_node_up says which answered.
func TestMergeMetrics(t *testing.T) {
	out := string(mergeMetrics(map[string][]byte{
		"n1": []byte("# TYPE magrathea_raft_leader gauge\nmagrathea_raft_leader 1\n"),
		"n2": []byte("# TYPE magrathea_raft_leader gauge\nmagrathea_raft_leader 0\n"),
		"n3": nil,
	}))
	for _, want := range []string{`magrathea_raft_leader{node="n1"} 1`, `magrathea_raft_leader{node="n2"} 0`,
		`magrathea_monitor_node_up{node="n3"} 0`, `magrathea_monitor_node_up{node="n1"} 1`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Count(out, "# TYPE magrathea_raft_leader") != 1 {
		t.Errorf("the family is not merged:\n%s", out)
	}
}

package admin

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestMonitor (plans/12, step 0.6h1): the metrics and the logs of each node through the monitoring API; the role
// monitor reads only telemetry; a user without a role can not.
func TestMonitor(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	nodes, err := alice.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := nodes.GetNodes()[0].GetId()
	m, err := alice.NodeMetrics(ctx, id)
	if err != nil || m.GetNodeName() != "n1" || !strings.Contains(string(m.GetText()), "magrathea_raft_leader 1") {
		t.Fatalf("metrics: %v %v", m.GetNodeName(), err)
	}
	var logs []*apiv1.LogEntry
	if err := alice.NodeLogs(ctx, id, &apiv1.StreamLogsRequest{MinLevel: "info"}, func(e *apiv1.LogEntry) { logs = append(logs, e) }); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range logs {
		found = found || e.GetMessage() == "magrathea server running"
	}
	if !found || logs[0].GetNodeName() != "n1" {
		t.Fatalf("logs: %d entries, server start found %v", len(logs), found)
	}
	// The role monitor: telemetry, not the state.
	mon, _ := invite(t, alice, "mona", "monitor")
	if _, err := mon.NodeMetrics(ctx, id); err != nil {
		t.Errorf("monitor role: %v", err)
	}
	if _, err := mon.Devices(ctx); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the monitor role reads the devices: %v", err)
	}
	plain, _ := invite(t, alice, "pat")
	if _, err := plain.NodeMetrics(ctx, id); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a user without a role reads the metrics: %v", err)
	}
}

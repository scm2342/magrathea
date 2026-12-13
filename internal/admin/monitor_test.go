package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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
	// Spans (sampled, 10 %): 100 API calls give spans with a very high probability (0.9^100 ≈ 0.003 % none).
	for range 100 {
		if _, err := alice.NodeMetrics(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	var spans []*apiv1.SpanEntry
	if err := alice.NodeSpans(ctx, id, &apiv1.StreamSpansRequest{Operation: "magrathea.api.v1.MonitorService"},
		func(e *apiv1.SpanEntry) { spans = append(spans, e) }); err != nil {
		t.Fatal(err)
	}
	if len(spans) == 0 || spans[0].GetNodeName() != "n1" || spans[0].GetTraceId() == "" {
		t.Errorf("spans of the API calls: %v", spans)
	}
	// The role monitor: telemetry, not the state.
	mon, _ := invite(t, alice, "mona", "monitor")
	if _, err := mon.NodeMetrics(ctx, id); err != nil {
		t.Errorf("monitor role: %v", err)
	}
	// Plan 55: monitor logs, top and traces list the server nodes first; the role monitor gets only their IDs and
	// names, not the state of the nodes.
	mn, err := mon.Nodes(ctx)
	if err != nil || len(mn.GetNodes()) != 1 || mn.GetNodes()[0].GetName() != "n1" || mn.GetNodes()[0].GetId() != id {
		t.Fatalf("the monitor role lists the nodes: %v %v", mn, err)
	}
	if n := mn.GetNodes()[0]; n.GetIp4() != "" || n.GetVersion() != "" || n.GetRole() != "" || len(n.GetApiEndpoints()) > 0 ||
		mn.GetFingerprint() != "" || mn.GetManifestVersion() != 0 {
		t.Errorf("the monitor role reads the state of the nodes: %v", mn)
	}
	// Release 0.19 (question 206): each user gets the own devices, also with only the role monitor; not the devices
	// of others.
	ds, err := mon.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.GetOwner() != "mona" {
			t.Errorf("the monitor role reads the device %s of %s", d.GetName(), d.GetOwner())
		}
	}
	// A-04 (SR-2026-12-13): the role monitor reads no other state of the network through the API.
	for name, read := range map[string]func() error{
		"users":           func() error { _, err := mon.Users(ctx); return err },
		"groups":          func() error { _, err := mon.Groups(ctx); return err },
		"policy":          func() error { _, err := mon.Policy(ctx); return err },
		"routes":          func() error { _, err := mon.Routes(ctx); return err },
		"exit nodes":      func() error { _, err := mon.ExitNodes(ctx); return err },
		"dns":             func() error { _, _, err := mon.DNSRecords(ctx); return err },
		"profiles":        func() error { _, err := mon.Profiles(ctx); return err },
		"revisions":       func() error { _, err := mon.Revisions(ctx, 10); return err },
		"audit":           func() error { _, err := mon.AuditEvents(ctx, time.Now().Add(-time.Hour)); return err },
		"webhook":         func() error { _, err := mon.Webhook(ctx); return err },
		"idps":            func() error { _, err := mon.ListIdps(ctx); return err },
		"edges":           func() error { _, err := mon.Edges(ctx); return err },
		"proposers":       func() error { _, err := mon.Proposers(ctx); return err },
		"access requests": func() error { _, err := mon.AccessRequests(ctx); return err },
		"rollout":         func() error { _, err := mon.Rollout(ctx); return err },
		"backups":         func() error { _, err := mon.BackupStatus(ctx); return err },
		"debug sessions":  func() error { _, err := mon.DebugSessions(ctx); return err },
	} {
		if err := read(); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the monitor role reads the %s: %v", name, err)
		}
	}
	// The hosts (with the server nodes) and the live paths: as Devices, only those of the own devices.
	hs, err := mon.Hosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.GetOwner() != "mona" {
			t.Errorf("the monitor role reads the host %s of %q", h.GetName(), h.GetOwner())
		}
	}
	if ps, err := mon.Paths(ctx); err != nil || len(ps.GetPaths()) != 0 {
		t.Errorf("the monitor role reads the paths of other devices: %v %v", ps, err)
	}
	plain, _ := invite(t, alice, "pat")
	if _, err := plain.NodeMetrics(ctx, id); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a user without a role reads the metrics: %v", err)
	}
}

// TestS288StreamLimit (SR-2026-12-13): a read of the recent logs or spans (without follow) stops after
// MaxStreamRecords records of one node and says so; a compromised node can not fill the memory of the frontend. Before
// the fix the client took each record until the node closed the stream.
func TestS288StreamLimit(t *testing.T) {
	defer func(n int) { MaxStreamRecords = n }(MaxStreamRecords)
	MaxStreamRecords = 3
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	nodes, err := alice.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = alice.NodeLogs(ctx, nodes.GetNodes()[0].GetId(), &apiv1.StreamLogsRequest{MinLevel: "debug"},
		func(*apiv1.LogEntry) { n++ })
	if n > 3 || !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("%d records, error %v", n, err)
	}
}

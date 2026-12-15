package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUninstallGuards (S-374, SR-2026-12-15b): uninstall -server -purge asks for the name of the network (the state of
// the last node is the network), as on Linux, on each system; uninstall refuses the role that this host does not have
// (else the device uninstall of a server node removed the binary of the node).
func TestUninstallGuards(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "node.json"), []byte(`{"network_name":"home"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if err := confirmNetworkRemoval(dir, strings.NewReader("no\n"), &stderr); err == nil {
		t.Error("removed without the name")
	}
	if !strings.Contains(stderr.String(), `"home"`) {
		t.Errorf("the question: %q", stderr.String())
	}
	if err := confirmNetworkRemoval(dir, strings.NewReader("home\n"), &stderr); err != nil {
		t.Errorf("the name: %v", err)
	}
	if err := confirmNetworkRemoval(t.TempDir(), strings.NewReader(""), &stderr); err != nil {
		t.Errorf("no node: %v", err)
	}
	// A node of server join has no network name in node.json: the question names the node (found by level B).
	joined := t.TempDir()
	if err := os.WriteFile(filepath.Join(joined, "node.json"), []byte(`{"node_id":"nod_1","network_id":"net_1"}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	if err := confirmNetworkRemoval(joined, strings.NewReader("wrong\n"), &stderr); err == nil {
		t.Error("a joined node removed without the question")
	}
	if err := confirmNetworkRemoval(joined, strings.NewReader("nod_1\n"), &stderr); err != nil {
		t.Errorf("a joined node with its ID: %v", err)
	}
	for _, c := range []struct {
		server, device, node, ok bool
	}{
		{false, true, false, true}, {false, false, false, true}, {false, false, true, false},
		{true, false, true, true}, {true, false, false, true}, {true, true, false, false},
	} {
		if err := uninstallRole(c.server, c.device, c.node); (err == nil) != c.ok {
			t.Errorf("-server=%v, device %v, node %v: %v", c.server, c.device, c.node, err)
		}
	}
}

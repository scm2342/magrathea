//go:build linux && !android

package devfeature

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestBridgeCapability (S-425): a Linux host reports the capability wireguard-bridge only with nft and the unit of its
// bridges (the agent: magrathea-wgbridge, a server node: magrathea-server-wgbridge).
func TestBridgeCapability(t *testing.T) {
	units, tools := t.TempDir(), t.TempDir()
	old := unitDirs
	unitDirs = []string{units}
	t.Cleanup(func() { unitDirs = old })
	nft := filepath.Join(tools, "nft")
	t.Setenv("MAGRATHEA_NFT", nft)
	has := func(l []string) bool { return slices.Contains(l, WireGuardBridge) }
	if has(Report()) || has(Host()) {
		t.Fatal("the capability without nft and without the units")
	}
	if err := os.WriteFile(filepath.Join(units, "magrathea-wgbridge.service"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if has(Report()) {
		t.Error("the capability of the agent without nft")
	}
	if err := os.WriteFile(nft, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if !has(Report()) || has(Host()) {
		t.Errorf("with nft and the unit of the agent: the agent %v, the node %v", has(Report()), has(Host()))
	}
	if err := os.WriteFile(filepath.Join(units, "magrathea-server-wgbridge.service"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !has(Host()) {
		t.Error("the node with nft and its unit: no capability")
	}
}

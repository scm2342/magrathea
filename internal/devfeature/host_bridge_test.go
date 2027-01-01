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

// TestServiceCapability (plan 61 §8): a Linux agent reports the capability service-proxy only with the unit
// magrathea-services (no nft: the proxies run Nebula in user space); a server node never.
func TestServiceCapability(t *testing.T) {
	units := t.TempDir()
	old, oldABI := unitDirs, landlockABI
	unitDirs = []string{units}
	landlockABI = func() int { return 1 }
	t.Cleanup(func() { unitDirs, landlockABI = old, oldABI })
	t.Setenv("MAGRATHEA_NFT", filepath.Join(t.TempDir(), "nft"))
	has := func(l []string) bool { return slices.Contains(l, ServiceProxy) }
	if has(Report()) {
		t.Fatal("the capability without the unit")
	}
	if err := os.WriteFile(filepath.Join(units, "magrathea-services.service"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !has(Report()) || has(Host()) {
		t.Errorf("with the unit: the agent %v, the node %v", has(Report()), has(Host()))
	}
	// Plan 77 §4.3: the proxies of the agent take the identity from the certificate (a capability of the host).
	if r := Report(); !slices.Contains(r, ServiceIdentityCert) || slices.Contains(Host(), ServiceIdentityCert) ||
		!IsHostCapability(ServiceIdentityCert) {
		t.Errorf("the capability %s: the agent %v, the node %v", ServiceIdentityCert, r, Host())
	}
	// S-451 (SR-2026-12-19): without Landlock each proxy stops at once, so the capability needs Landlock, or the choice
	// of the admin -without-landlock in the unit or in a drop-in of it.
	landlockABI = func() int { return 0 }
	if has(Report()) {
		t.Error("the capability without Landlock")
	}
	dropin := filepath.Join(units, "magrathea-services.service.d")
	if err := os.MkdirAll(dropin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropin, "landlock.conf"), []byte("[Service]\nExecStart=\n"+
		"ExecStart=/usr/local/bin/magrathea services supervise -dir /var/lib/magrathea -without-landlock\n"),
		0o644); err != nil {
		t.Fatal(err)
	}
	if !has(Report()) {
		t.Error("no capability with -without-landlock in a drop-in")
	}
}

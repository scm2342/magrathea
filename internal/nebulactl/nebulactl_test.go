package nebulactl

import (
	"encoding/json"
	"testing"
)

func TestParseVersion(t *testing.T) {
	v, err := parseVersion(json.RawMessage(`{"version":"1.12.0"}`))
	if err != nil || v != "1.12.0" {
		t.Fatalf("parseVersion = %q, %v", v, err)
	}
	for _, bad := range []string{`"1.12.0"`, `{}`, `[]`, `nope`} {
		if _, err := parseVersion(json.RawMessage(bad)); err == nil {
			t.Errorf("parseVersion(%s): no error", bad)
		}
	}
}

func TestFromConfigMissingFile(t *testing.T) {
	if _, err := FromConfig("/nonexistent/magrathea-test.yml", 0); err == nil {
		t.Fatal("FromConfig with a missing file: no error")
	}
}

func TestParseHostmap(t *testing.T) {
	// The format of nebula/e2e/testdata/commands_output.golden (list-hostmap -json).
	h, err := parseHostmap(json.RawMessage(`[{"vpnAddrs":["10.87.0.1","fd00::1"],"localIndex":1,"remoteIndex":2,` +
		`"remoteAddrs":["192.0.2.1:4242"],"cert":null,"messageCounter":3,"currentRemote":"192.0.2.1:4242"}]`))
	if err != nil || len(h) != 1 || h[0].VpnAddrs[0] != "10.87.0.1" {
		t.Fatalf("hostmap %+v, %v", h, err)
	}
	h, err = parseHostmap(json.RawMessage(`[{"vpnAddrs":["10.87.0.2"],"currentRemote":"192.0.2.2:4242",` +
		`"cert":{"details":{"name":"laptop.alice","networks":["10.87.0.2/16"]},"version":2}}]`))
	if err != nil || h[0].Name() != "laptop.alice" || h[0].CurrentRemote != "192.0.2.2:4242" {
		t.Fatalf("hostmap with a certificate %+v, %v", h, err)
	}
	// A dual-stack peer is in the hostmap once for each overlay address (the map of Nebula has one key for each):
	// one tunnel.
	h, err = parseHostmap(json.RawMessage(`[{"vpnAddrs":["10.87.0.1","fd00::1"],"localIndex":7,"currentRemote":"192.0.2.1:4242"},` +
		`{"vpnAddrs":["10.87.0.1","fd00::1"],"localIndex":7,"currentRemote":"192.0.2.1:4242"},` +
		`{"vpnAddrs":["10.87.0.2"],"localIndex":8}]`))
	if err != nil || len(h) != 2 {
		t.Fatalf("dual-stack hostmap: %d tunnels, want 2 (%+v %v)", len(h), h, err)
	}
	if h, err := parseHostmap(json.RawMessage(`[]`)); err != nil || len(h) != 0 {
		t.Errorf("empty hostmap: %+v %v", h, err)
	}
	if _, err := parseHostmap(json.RawMessage(`{}`)); err == nil {
		t.Error("object accepted")
	}
}

// TestHostmapPaths (plan 34): the path of a tunnel: direct with a current remote, through a relay without one, none
// without both; the relays through this host.
func TestHostmapPaths(t *testing.T) {
	h, err := parseHostmap(json.RawMessage(`[` +
		`{"vpnAddrs":["10.87.0.5"],"localIndex":1,"currentRemote":"192.0.2.5:4242","currentRelaysToMe":[],"currentRelaysThroughMe":["10.87.0.9"]},` +
		`{"vpnAddrs":["10.87.0.6"],"localIndex":2,"currentRemote":"invalid AddrPort","currentRelaysToMe":["10.87.0.1"]},` +
		`{"vpnAddrs":["10.87.0.7"],"localIndex":3,"currentRemote":""}]`))
	if err != nil || len(h) != 3 {
		t.Fatalf("%+v %v", h, err)
	}
	for i, want := range []string{PathDirect, PathRelay, PathNone} {
		if got := h[i].Path(); got != want {
			t.Errorf("tunnel %d: %s, want %s", i, got, want)
		}
	}
	if len(h[0].RelaysThroughMe) != 1 || h[1].RelaysToMe[0] != "10.87.0.1" {
		t.Errorf("the relays: %+v", h)
	}
}

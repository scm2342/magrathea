package wgconf

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func response() *apiv1.GetWireGuardPeerConfigResponse {
	return &apiv1.GetWireGuardPeerConfigResponse{PeerName: "phone", Address4: "10.99.3.7/32",
		Address6: "fd99:0:0:3::7/128", Dns4: "10.99.3.1", Dns6: "fd99:0:0:3::1", Zone: "home.arpa", Mtu: 1280,
		BridgePublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		Endpoint:        "wg.example.org:51820", AllowedIps: []string{"10.99.3.1/32", "100.64.0.0/16", "fd99:0:0:3::1/128"},
		KeepaliveS: 25}
}

func TestFile(t *testing.T) {
	priv, pub, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := PublicKey(priv); err != nil || !bytes.Equal(p, pub) {
		t.Fatalf("the public key: %v", err)
	}
	c, err := FromResponse(response(), priv)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.File()
	if err != nil {
		t.Fatal(err)
	}
	want := "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(priv) + "\n" +
		"Address = 10.99.3.7/32, fd99:0:0:3::7/128\nDNS = 10.99.3.1, fd99:0:0:3::1, home.arpa\nMTU = 1280\n\n" +
		"[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = wg.example.org:51820\n" +
		"AllowedIPs = 10.99.3.1/32, 100.64.0.0/16, fd99:0:0:3::1/128\nPersistentKeepalive = 25\n"
	if f != want {
		t.Fatalf("the file:\n%s\nwant:\n%s", f, want)
	}
	c, err = FromResponse(response(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := c.File(); !strings.Contains(f, "# PrivateKey = <") || strings.Contains(f, "\nPrivateKey") {
		t.Fatalf("the file without a key:\n%s", f)
	}
	r := response()
	r.Endpoint = "[fd00::1]:51820"
	if c, err := FromResponse(r, nil); err != nil {
		t.Fatal(err)
	} else if f, _ := c.File(); !strings.Contains(f, "Endpoint = [fd00::1]:51820\n") {
		t.Fatalf("an IPv6 endpoint:\n%s", f)
	}
}

// TestInjection (plan 58 §4): a value with a new line or another key never goes into the file.
func TestInjection(t *testing.T) {
	for name, change := range map[string]func(*apiv1.GetWireGuardPeerConfigResponse){
		"zone":     func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Zone = "home.arpa\nPostUp = touch /x" },
		"zone2":    func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Zone = "a b" },
		"endpoint": func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Endpoint = "x\nPostUp=id:1" },
		"host":     func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Endpoint = "a;id:1" },
		"port":     func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Endpoint = "a:0" },
		"address":  func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Address4 = "10.0.0.1/32\nPostUp = x" },
		"allowed":  func(r *apiv1.GetWireGuardPeerConfigResponse) { r.AllowedIps = []string{"0.0.0.0/0 # x"} },
		"dns":      func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Dns4 = "fe80::1%eth0" },
		"key":      func(r *apiv1.GetWireGuardPeerConfigResponse) { r.BridgePublicKey = "AAAA" },
		"none":     func(r *apiv1.GetWireGuardPeerConfigResponse) { r.AllowedIps = nil },
		// S-404 (SR-2026-12-18): a zone of an IPv6 address may hold any character in netip.
		"endpoint zone": func(r *apiv1.GetWireGuardPeerConfigResponse) {
			r.Endpoint = "[fe80::1%x\n[Interface]\nPostUp = id]:51820"
		},
		// S-410: one node can not make the peer a full tunnel or send its DNS outside the tunnel.
		"default route": func(r *apiv1.GetWireGuardPeerConfigResponse) { r.AllowedIps = []string{"0.0.0.0/0"} },
		"half route":    func(r *apiv1.GetWireGuardPeerConfigResponse) { r.AllowedIps = []string{"0.0.0.0/1", "128.0.0.0/1"} },
		"default 6":     func(r *apiv1.GetWireGuardPeerConfigResponse) { r.AllowedIps = append(r.AllowedIps, "2000::/3") },
		"dns outside":   func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Dns4 = "192.0.2.53" },
		"endpoint zone line": func(r *apiv1.GetWireGuardPeerConfigResponse) {
			r.Endpoint = "[fe80::1%x\nAllowedIPs = 0.0.0.0/0 #]:51820"
		},
		"endpoint zone plain": func(r *apiv1.GetWireGuardPeerConfigResponse) { r.Endpoint = "[fe80::1%eth0]:51820" },
	} {
		r := response()
		change(r)
		if _, err := FromResponse(r, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDNSName(t *testing.T) {
	for s, ok := range map[string]bool{"a": true, "home.arpa.": true, "x-1.example.org": true, "": false, ".": false,
		"-a": false, "a-": false, "a..b": false, "a_b": false, "ä": false, strings.Repeat("a", 64): false} {
		if DNSName(s) != ok {
			t.Errorf("DNSName(%q) = %v", s, !ok)
		}
	}
}

// keys are the only keys of a file (plan 58 §4).
var keys = map[string]bool{"PrivateKey": true, "Address": true, "DNS": true, "MTU": true, "PublicKey": true,
	"Endpoint": true, "AllowedIPs": true, "PersistentKeepalive": true}

// FuzzFile (plan 58 §4): each file has only the two sections and the keys above, one value on each line.
func FuzzFile(f *testing.F) {
	r := response()
	f.Add(r.Address4, r.Address6, r.Dns4, r.Zone, r.Endpoint, r.AllowedIps[1], uint32(1280))
	f.Add("10.0.0.1/32\nPostUp = x", "", "", "a\n[Interface]", "h:1", "::/0", uint32(0))
	f.Add(r.Address4, r.Address6, r.Dns4, r.Zone, "[fe80::1%a\nPostUp = x]:1", r.AllowedIps[1], uint32(0))
	f.Fuzz(func(t *testing.T, a4, a6, dns, zone, endpoint, allowed string, mtu uint32) {
		r := response()
		r.Address4, r.Address6, r.Dns4, r.Zone, r.Endpoint, r.Mtu = a4, a6, dns, zone, endpoint, mtu
		r.AllowedIps = append(r.AllowedIps, allowed)
		c, err := FromResponse(r, nil)
		if err != nil {
			return
		}
		file, err := c.File()
		if err != nil {
			t.Fatalf("Check passed, File failed: %v", err)
		}
		if strings.Count(file, "[Interface]") != 1 || strings.Count(file, "[Peer]") != 1 ||
			strings.Index(file, "[Interface]") != 0 {
			t.Fatalf("the sections of the file:\n%s", file)
		}
		for line := range strings.Lines(file) {
			line = strings.TrimSuffix(line, "\n")
			if line == "" || line == "[Interface]" || line == "[Peer]" || strings.HasPrefix(line, "# PrivateKey = ") {
				continue
			}
			k, v, ok := strings.Cut(line, " = ")
			if !ok || !keys[k] || strings.ContainsAny(v, "\r#;$`'\"\\") || strings.Contains(v, " = ") {
				t.Fatalf("the line %q", line)
			}
		}
	})
}

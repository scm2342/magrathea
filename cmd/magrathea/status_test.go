package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// TestTimeTexts: one format of a time and of a remaining time in the human output.
func TestTimeTexts(t *testing.T) {
	at := time.Date(2026, 11, 27, 22, 5, 30, 0, time.Local)
	if got := localTime(at); got != "2026-11-27 22:05" {
		t.Errorf("localTime: %q", got)
	}
	for d, want := range map[time.Duration]string{-time.Minute: "0 min", 45*time.Minute + 30*time.Second: "45 min",
		31*time.Hour + 19*time.Minute: "31 h", 1898*time.Hour + 56*time.Minute: "79 days"} {
		if got := remaining(d); got != want {
			t.Errorf("remaining(%v) = %q, want %q", d, got, want)
		}
	}
	// DOCS-FLOWS-06 (plan 67 B10): an expired certificate is "expired", as in the TUI and the web GUI.
	if got := validFor(-time.Minute); got != "expired" {
		t.Errorf("validFor: %q", got)
	}
	if got := validFor(45 * time.Minute); got != "45 min" {
		t.Errorf("validFor: %q", got)
	}
}

// TestManifestLine: the line of the freshness statement in magrathea status (ADR-0043).
func TestManifestLine(t *testing.T) {
	now := time.Date(2026, 11, 27, 22, 0, 0, 0, time.UTC)
	if l := manifestLine(3, 0, 0, now); !strings.Contains(l, "no freshness statement") {
		t.Error(l)
	}
	if l := manifestLine(3, 3, now.Add(-2*time.Hour).UnixMilli(), now); !strings.Contains(l, "2 h ago") || strings.Contains(l, "WARNING") {
		t.Error(l)
	}
	if l := manifestLine(3, 3, now.Add(-8*24*time.Hour).UnixMilli(), now); !strings.Contains(l, "WARNING") {
		t.Error(l)
	}
	if l := manifestLine(4, 3, now.Add(-time.Hour).UnixMilli(), now); !strings.Contains(l, "not confirmed yet") ||
		strings.Contains(l, "confirmed by the voters at") {
		t.Error(l)
	}
}

// TestRouteLines (plan 31, question 169): the routes in magrathea status; a route whose network is a local network
// of the host: the local network wins (the metric), unless the route is forced.
func TestRouteLines(t *testing.T) {
	yml := []byte(`tun:
  unsafe_routes:
    - route: 192.168.2.0/24
      via: 10.87.0.17
      metric: 30000
    - route: 10.20.0.0/16
      via: 10.87.0.17
    - route: 172.16.0.0/12
      via: 10.87.0.18
      metric: 30000
    - route: 192.168.9.0/24
      via: 10.87.0.17
    - route: 0.0.0.0/0
      via: 10.87.0.18
      install: false
`)
	locals := map[string][]netip.Prefix{
		"eth2":  {netip.MustParsePrefix("192.168.2.0/24")},
		"wlan0": {netip.MustParsePrefix("10.20.5.0/24")},
		"eth3":  {netip.MustParsePrefix("192.168.9.0/24")},
	}
	got := strings.Join(routeLines(yml, locals), "\n")
	for _, want := range []string{
		"192.168.2.0/24 on the local network of eth2 (the local network wins; routes.forced: the overlay)",
		"10.20.0.0/16 through the overlay, but 10.20.5.0/24 of wlan0 stays local",
		"172.16.0.0/12 through the overlay",
		"192.168.9.0/24 through the overlay (forced: it replaces the route of the local network of eth3)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("without %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "0.0.0.0/0") {
		t.Errorf("the route of the exit node (not installed):\n%s", got)
	}
}

// TestEntitlementsLine (S-18): status warns when the current manifest has one voter.
func TestEntitlementsLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "trust", "manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(v int, voters int) {
		m := &signv1.Manifest{Version: uint64(v)}
		for i := range voters {
			m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: fmt.Sprint("nod_", i), Role: signv1.ManifestNode_ROLE_VOTER})
		}
		body, _ := proto.Marshal(m)
		raw, _ := proto.Marshal(&signv1.Signed{Body: body})
		if err := os.WriteFile(filepath.Join(dir, "trust", "manifests", fmt.Sprintf("%d.pb", v)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(1, 1)
	write(2, 3)
	if l := entitlementsLine(dir, 1); !strings.Contains(l, "no effect") {
		t.Errorf("one voter: %q", l)
	}
	if l := entitlementsLine(dir, 2); l != "" {
		t.Errorf("three voters: %q", l)
	}
}

// TestSocketDNSLine: the DNS line of the status through the agent socket has no space at the end when there is no
// reason (seen on the Mac in level C, plan 51).
func TestSocketDNSLine(t *testing.T) {
	for _, c := range []struct {
		d    *localv1.LocalDNS
		want string
	}{
		{&localv1.LocalDNS{Mode: "split"}, "split"},
		{&localv1.LocalDNS{Mode: "off", Reason: "no dns.json"}, "off (no dns.json)"},
	} {
		if got := socketDNSLine(c.d); got != c.want {
			t.Errorf("socketDNSLine(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// TestSocketStatus (plan 67 B10, DOCS-FLOWS-06, DOCS-FLOWS-07): the output through the agent socket has the lines of
// the output from the files where the answer has the data, and an expired certificate is "expired".
func TestSocketStatus(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.Local)
	st := &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home", DeviceState: "active",
		ManifestConfirmedMs: now.Add(-2 * time.Hour).UnixMilli(), UpdateRefused: "dns/v2",
		Certificates: []*localv1.LocalCertificate{
			{Kind: "operational", Addresses: []string{"10.87.0.2"}, NotAfterMs: now.Add(-time.Minute).UnixMilli()},
			{Kind: "bootstrap", Addresses: []string{"10.87.0.2"}, NotAfterMs: now.Add(30 * time.Hour).UnixMilli(),
				InUse: true}}}
	var b bytes.Buffer
	printSocketStatus(&b, st, "/run/magrathea-agent/agent.sock", false, now)
	for _, want := range []string{"Manifest:    confirmed by the voters at", "(2 h ago)", "Update:      ",
		"Operational: 10.87.0.2, valid until", "(expired)", "In use:      the bootstrap certificate"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}

// TestStatusWaitingNotice (DOCS-FLOWS-01, plan 67 B11): a waiting device shows the notice with the next step and its
// verification code.
func TestStatusWaitingNotice(t *testing.T) {
	st := &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home",
		DeviceState: "quarantined", VerificationCode: "ABCD-EFGH"}
	var b bytes.Buffer
	printSocketStatus(&b, st, "/run/magrathea-agent/agent.sock", false, time.Now())
	if want := "Notice:      This device waits for the approval of your admin. Tell your admin the verification " +
		"code ABCD-EFGH."; !strings.Contains(b.String(), want) {
		t.Errorf("no %q in:\n%s", want, b.String())
	}
}

// TestStatusRestrictions (plan 79 §4.10, G-15): magrathea status shows each cause of a restriction with the gatekeeper
// and the time, the text of the gatekeeper with the label "not verified", the help, and a notice with the deadline.
func TestStatusRestrictions(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.Local)
	st := &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home", DeviceState: "active",
		Restrictions: []*apiv1.Restriction{
			{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: now.Add(-2 * time.Hour).UnixMilli(),
				Reason: "disk-unencrypted", Text: "Turn on the disk encryption.", Help: "https://help.example/disk"},
			{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: now.Add(30 * time.Hour).UnixMilli()}}}
	var b bytes.Buffer
	printSocketStatus(&b, st, "/run/magrathea-agent/agent.sock", false, now)
	want := "Restricted:  restricted by wonko since 2027-01-02 10:00 (reason: disk-unencrypted)\n" +
		"Restricted:  Message of wonko, not verified: Turn on the disk encryption.\n" +
		"Restricted:  Help: https://help.example/disk\n" +
		"Restricted:  zaphod has no current report of this device: after 2027-01-03 18:00, this device is restricted\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("no\n%s\nin:\n%s", want, b.String())
	}
}

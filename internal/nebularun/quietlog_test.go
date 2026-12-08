package nebularun

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
)

// TestQuietHandshakeLog (the field test of 2026-12-08, question 421): on a network without IPv6, each handshake to
// an IPv6 address of a peer fails at once with "network is unreachable". Nebula logs it as an error; Magrathea logs
// it at the level debug. Other errors of the handshake stay errors; the level of the configuration still applies.
func TestQuietHandshakeLog(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(&buf)
	unreachable := fmt.Errorf("sendto: %w", syscall.ENETUNREACH)
	l.With("vpnAddrs", "10.23.42.254").Error("Failed to send handshake message", "udpAddr", "[2001:db8::1]:4242",
		"error", unreachable)
	if strings.Contains(buf.String(), "Failed to send") {
		t.Errorf("network is unreachable at the level info:\n%s", buf.String())
	}
	l.Error("Failed to send handshake message", "error", errors.New("sendto: operation not permitted"))
	if !strings.Contains(buf.String(), "level=ERROR") {
		t.Errorf("another error is not an error:\n%s", buf.String())
	}
	c := config.NewC(l)
	if err := c.LoadString("logging:\n  level: debug\n"); err != nil {
		t.Fatal(err)
	}
	if err := logging.ApplyConfig(l, c); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	l.Error("Failed to send handshake message", "error", unreachable)
	if !strings.Contains(buf.String(), "level=DEBUG") {
		t.Errorf("not at the level debug:\n%s", buf.String())
	}
}

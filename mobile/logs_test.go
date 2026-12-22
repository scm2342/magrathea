package mobile

import (
	"log/slog"
	"strings"
	"testing"
)

// TestCoreLogRing (question 535): the lines of the core (the resolver, the VPN) and of Nebula go into the ring of the
// scope logs, with the lines of the agent. Nebula only from the level info: its debug lines can come for each packet.
func TestCoreLogRing(t *testing.T) {
	c := NewCore(t.TempDir(), newFakePlatform(t))
	c.log.Warn("dns: a forward failed", "path", "underlay")
	c.log.Debug("a debug line of the core")
	c.neb.log.Info("Handshake message received")
	c.neb.log.Debug("a debug line of nebula")
	c.options().Log.Info("a line of the agent")
	got := c.ring.Text(slog.LevelDebug, 1<<20)
	for _, want := range []string{"dns: a forward failed", "a debug line of the core", "Handshake message received",
		"a line of the agent"} {
		if !strings.Contains(got, want) {
			t.Errorf("the ring has no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "a debug line of nebula") {
		t.Errorf("a debug line of Nebula in the ring:\n%s", got)
	}
	if c.options().LogRing != c.ring {
		t.Error("the agent has another ring")
	}
}

// TestLogsExport (question 535): "Share the logs" gets the ring as text: a first line with the version and the time,
// then the lines of the level info and higher (the core, the agent, Nebula), without the debug lines.
func TestLogsExport(t *testing.T) {
	c := NewCore(t.TempDir(), newFakePlatform(t))
	c.log.Info("a line of the core")
	c.log.Debug("a debug line")
	got := c.Logs()
	first, rest, _ := strings.Cut(got, "\n")
	if !strings.HasPrefix(first, "# Magrathea "+Version+", the log of this phone at ") ||
		!strings.Contains(rest, "a line of the core") || strings.Contains(rest, "a debug line") {
		t.Fatalf("%q", got)
	}
}

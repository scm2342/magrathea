package mobile

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/scm2342/magrathea/internal/capture"
)

// TestCoreCapture: the capture of the app (plan 75 step f): the start also without the VPN, logcat at the level debug
// during the capture, the events of Android, the queries of the DNS of the core with their names (question 641), the
// export after the stop, and the delete.
func TestCoreCapture(t *testing.T) {
	c, _, _ := joinedCore(t)
	c.res.forward = func(req *dns.Msg, _ []string) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		return m
	}
	if c.level.Level() != slog.LevelInfo {
		t.Fatalf("the level of logcat before the capture: %v", c.level.Level())
	}
	// A network event without a capture is not recorded (and does not fail).
	c.NetworkEvent("available", "before")
	st, err := c.StartCapture(60_000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st, `"running":true`) {
		t.Fatalf("the state after the start: %s", st)
	}
	if c.level.Level() != slog.LevelDebug {
		t.Fatalf("the level of logcat during the capture: %v", c.level.Level())
	}
	c.NetworkEvent("lost", "wlan0")
	req := new(dns.Msg)
	req.SetQuestion("example.org.", dns.TypeA)
	c.res.resolve(req, []string{"192.0.2.53:53"}, false)
	if _, err := c.ExportCapture(filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("an export during the capture")
	}
	if _, err := c.StopCapture(); err != nil {
		t.Fatal(err)
	}
	if c.level.Level() != slog.LevelInfo {
		t.Fatalf("the level of logcat after the capture: %v", c.level.Level())
	}
	path := filepath.Join(t.TempDir(), "capture.jsonl.gz")
	n, err := c.ExportCapture(path)
	if err != nil || n == 0 {
		t.Fatalf("export: %d %v", n, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the exported file: %v %v", fi, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events, dnsNames []string
	var kinds []string
	err = capture.Read(f, func(r capture.Record) error {
		kinds = append(kinds, r.Kind)
		var m map[string]any
		_ = json.Unmarshal(r.Data, &m)
		switch r.Kind {
		case capture.KindEvent:
			events = append(events, m["event"].(string)+" "+m["detail"].(string))
		case capture.KindDNS:
			dnsNames = append(dnsNames, m["name"].(string)+" "+m["path"].(string))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(events, ",") != "lost wlan0" {
		t.Errorf("events %q (kinds %v)", events, kinds)
	}
	if strings.Join(dnsNames, ",") != "example.org underlay" {
		t.Errorf("DNS %q (kinds %v)", dnsNames, kinds)
	}
	if kinds[0] != capture.KindHeader || kinds[len(kinds)-1] != capture.KindEnd {
		t.Errorf("kinds %v", kinds)
	}
	// The observer of the DNS stops with the capture.
	if c.res.observe.Load() != nil {
		t.Error("the DNS observer after the capture")
	}
	if err := c.DeleteCapture(); err != nil {
		t.Fatal(err)
	}
	if st, _ := c.CaptureStatus(); strings.Contains(st, `"file":true`) {
		t.Fatalf("the state after the delete: %s", st)
	}
}

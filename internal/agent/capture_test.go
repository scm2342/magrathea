package agent

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/nebulalog"
	"google.golang.org/protobuf/proto"
)

// exportCapture reads the whole capture file through the local API.
func exportCapture(t *testing.T, l *localService, ctx context.Context) []byte {
	t.Helper()
	var out []byte
	for {
		resp, err := l.ExportCapture(ctx, connect.NewRequest(&localv1.ExportCaptureRequest{Offset: int64(len(out))}))
		if err != nil {
			t.Fatalf("ExportCapture: %v", err)
		}
		out = append(out, resp.Msg.GetData()...)
		if int64(len(out)) >= resp.Msg.GetSize() {
			return out
		}
		if len(resp.Msg.GetData()) == 0 {
			t.Fatal("ExportCapture: no progress")
		}
	}
}

// TestCaptureLocalAPI (plan 75 step b): the start and the export need the right of the settings; the status, the
// stop and the delete only the use. The file has the header, the lines of the agent and the end.
func TestCaptureLocalAPI(t *testing.T) {
	unixOnly(t)
	a := New(Options{Dir: t.TempDir(), SettingsGroup: "magrathea-settings-none"})
	a.state = &State{DeviceID: "dev_1"}
	l := &localService{a}
	uid := os.Getuid()
	a.own = unixUser(uint32(uid + 1))
	member := withPeer(context.Background(), "someone", unixUser(uint32(uid)))
	root := withPeer(context.Background(), "root", unixUser(0))
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}

	if _, err := l.StartCapture(member, connect.NewRequest(&localv1.StartCaptureRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("StartCapture by a member of the socket group: %v", err)
	}
	resp, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{DurationMs: 60_000}))
	if err != nil {
		t.Fatal(err)
	}
	if st := resp.Msg.GetStatus(); !st.GetRunning() || !st.GetAllowed() || st.GetUntilMs()-st.GetStartMs() != 60_000 {
		t.Fatalf("status %v", st)
	}
	if !a.captureActive() {
		t.Fatal("the agent does not see the capture")
	}
	a.log.Debug("a line at the level debug for the capture")
	got, err := l.GetCapture(member, connect.NewRequest(&localv1.GetCaptureRequest{}))
	if err != nil || !got.Msg.GetStatus().GetRunning() {
		t.Fatalf("GetCapture: %v %v", got, err)
	}
	if _, err := l.ExportCapture(root, connect.NewRequest(&localv1.ExportCaptureRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("ExportCapture while it runs: %v", err)
	}
	if _, err := l.StopCapture(member, connect.NewRequest(&localv1.StopCaptureRequest{})); err != nil {
		t.Fatalf("StopCapture by a member: %v", err)
	}
	if _, err := l.ExportCapture(member, connect.NewRequest(&localv1.ExportCaptureRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("ExportCapture by a member of the socket group: %v", err)
	}
	file := exportCapture(t, l, root)
	var kinds []string
	var logs strings.Builder
	if err := capture.Read(bytes.NewReader(file), func(r capture.Record) error {
		kinds = append(kinds, r.Kind)
		if r.Kind == capture.KindLog {
			logs.Write(r.Data)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if kinds[0] != capture.KindHeader || kinds[len(kinds)-1] != capture.KindEnd {
		t.Fatalf("kinds %v", kinds)
	}
	if !strings.Contains(logs.String(), "a line at the level debug for the capture") {
		t.Fatalf("the debug line is not in the capture: %s", logs.String())
	}
	if _, err := l.DeleteCapture(member, connect.NewRequest(&localv1.DeleteCaptureRequest{})); err != nil {
		t.Fatalf("DeleteCapture by a member: %v", err)
	}
	if st := a.captureStatus(); st.GetFile() || st.GetRunning() {
		t.Fatalf("after the delete: %v", st)
	}
}

// TestCaptureDeny (plan 75 §7, question 645): debug.capture deny refuses a start, and stops a capture that runs.
func TestCaptureDeny(t *testing.T) {
	unixOnly(t)
	a := New(Options{Dir: t.TempDir()})
	a.state = &State{DeviceID: "dev_1"}
	l := &localService{a}
	root := withPeer(context.Background(), "root", unixUser(0))
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOverride("debug.capture", `"deny"`, false); err != nil {
		t.Fatal(err)
	}
	if st := a.captureStatus(); st.GetRunning() || st.GetAllowed() || !strings.Contains(st.GetReason(), "debug.capture") {
		t.Fatalf("after deny: %v", st)
	}
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("StartCapture with deny: %v", err)
	}
}

// TestCaptureLogLevel (plan 75 §4): while a capture runs, Nebula logs at the level debug, also over a locked
// log.level; after the stop, the level of the setting comes back. A lock of debug.capture deny in a new bundle stops
// the capture.
func TestCaptureLogLevel(t *testing.T) {
	withExitNodes(t)
	a := newAgent(t.TempDir(), time.Now)
	a.state = &State{DeviceID: "dev_1"}
	b := &apiv1.ConfigBundle{NebulaConfig: []byte("lighthouse:\n  interval: 60\n"),
		Settings: []*apiv1.Setting{{Key: "log.level", Value: `"warning"`, Rule: "locked", Source: "network"}}}
	raw, _ := proto.Marshal(b)
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}
	level := func() string {
		t.Helper()
		yml, err := a.gens.Read("nebula.yml")
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range []string{"debug", "warning"} {
			if strings.Contains(string(yml), "level: "+l) {
				return l
			}
		}
		t.Fatalf("no level in\n%s", yml)
		return ""
	}
	root := withPeer(context.Background(), "root", unixUser(0))
	l := &localService{a}
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	if got := level(); got != "debug" {
		t.Fatalf("the level during the capture: %s", got)
	}
	// S-652: the ring of the debug mode keeps the level of the setting.
	if yml, _ := a.gens.Read("nebula.yml"); !strings.Contains(string(yml), "capture_log_level: warning") {
		t.Fatalf("no capture_log_level in\n%s", yml)
	}
	if _, err := l.StopCapture(root, connect.NewRequest(&localv1.StopCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	if got := level(); got != "warning" {
		t.Fatalf("the level after the capture: %s", got)
	}
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	b.Settings = append(b.Settings, &apiv1.Setting{Key: "debug.capture", Value: `"deny"`, Rule: "locked", Source: "network"})
	if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
		t.Fatal(err)
	}
	if st := a.captureStatus(); st.GetRunning() || !st.GetLocked() {
		t.Fatalf("after the locked deny: %v", st)
	}
	if got := level(); got != "warning" {
		t.Fatalf("the level after the locked deny: %s", got)
	}
}

// TestCaptureTick (plan 75 step c): a tick writes the new lines of the stream file of Nebula, the new tunnels (once),
// a snapshot and the metrics; the stop writes a last snapshot.
func TestCaptureTick(t *testing.T) {
	unixOnly(t)
	run := t.TempDir()
	start := time.Now()
	a := New(Options{Dir: t.TempDir(), NebulaRunDir: run, Registry: prometheus.NewRegistry(),
		Connects: func() []connstat.Connect {
			return []connstat.Connect{{TimeMs: start.Add(-time.Hour).UnixMilli(), Peer: "10.87.0.9", Path: "direct"},
				{TimeMs: start.Add(time.Second).UnixMilli(), Peer: "10.87.0.7", Path: "relay"}}
		}})
	a.state = &State{DeviceID: "dev_1"}
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	root := withPeer(context.Background(), "root", unixUser(0))
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	stream := filepath.Join(run, nebulalog.StreamName)
	if err := os.WriteFile(stream, []byte("level=debug msg=\"handshake\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg)
	q.SetQuestion("nas.home.internal.", dns.TypeA)
	a.stub.ServeDNS(&dnsWriter{}, q)
	st := &captureTicker{}
	a.captureTick(st)
	a.captureTick(st) // nothing new: no second connect, no second line
	// A restart of the agent (the VM test debug-mode): the new agent goes on after the lines of Nebula and the connects
	// that the capture has, and reads the lines that Nebula wrote meanwhile.
	a.capture.Load().Close()
	f, err := os.OpenFile(stream, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("level=debug msg=\"after the restart\"\n")
	_ = f.Close()
	opt := a.opt
	opt.Registry = prometheus.NewRegistry()
	a = New(opt)
	a.state = &State{DeviceID: "dev_1"}
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}
	l = &localService{a}
	a.captureTick(&captureTicker{running: true})
	if _, err := l.StopCapture(root, connect.NewRequest(&localv1.StopCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	var nebula, peers, dnsNames string
	if err := capture.Read(bytes.NewReader(exportCapture(t, l, root)), func(r capture.Record) error {
		count[r.Kind]++
		if r.Kind == capture.KindLog && strings.Contains(string(r.Data), `"src":"nebula"`) {
			nebula += string(r.Data)
		}
		if r.Kind == capture.KindConnect {
			peers += string(r.Data)
		}
		if r.Kind == capture.KindDNS {
			dnsNames += string(r.Data)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(nebula, "handshake") != 1 || strings.Count(nebula, "after the restart") != 1 {
		t.Errorf("the lines of Nebula: %s", nebula)
	}
	if count[capture.KindConnect] != 1 || !strings.Contains(peers, "10.87.0.7") {
		t.Errorf("the connects: %d %s", count[capture.KindConnect], peers)
	}
	if count[capture.KindDNS] != 1 || !strings.Contains(dnsNames, "nas.home.internal") {
		t.Errorf("the DNS queries: %d %s", count[capture.KindDNS], dnsNames)
	}
	if count[capture.KindSnapshot] != 3 || count[capture.KindMetrics] != 3 {
		t.Errorf("snapshots %d, metrics %d (the tick, the tick after the restart, and the stop)", count[capture.KindSnapshot], count[capture.KindMetrics])
	}
}

// dnsWriter is a dns.ResponseWriter from loopback.
type dnsWriter struct{ dns.ResponseWriter }

func (dnsWriter) RemoteAddr() net.Addr    { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000} }
func (dnsWriter) WriteMsg(*dns.Msg) error { return nil }

// TestNebulaDebugOnlyInCapture (S-652, Android): a line of Nebula under the level info goes into the capture, not into
// the ring of the debug mode and of "Share the logs".
func TestNebulaDebugOnlyInCapture(t *testing.T) {
	ring := NewLogRing()
	var got []string
	sink := func(l logLine) { got = append(got, l.text) }
	ring.r.sink.Store(&sink)
	log := slog.New(ring.NebulaHandler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Debug("dropped packet", "udpAddr", "192.0.2.7:4242")
	log.Info("handshake")
	if text := ring.Text(slog.LevelDebug, 1<<20); strings.Contains(text, "dropped packet") || !strings.Contains(text, "handshake") {
		t.Errorf("the ring: %q", text)
	}
	if len(got) != 2 || !strings.Contains(got[0], "dropped packet") {
		t.Errorf("the capture: %q", got)
	}
}

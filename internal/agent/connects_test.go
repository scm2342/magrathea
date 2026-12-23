package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
)

// TestStatusConnects (plan 65 §2, R-15): the status has the new tunnels of the file of magrathea nebula only for
// root, the user of the agent and the user who joined; another user of the socket gets none.
func TestStatusConnects(t *testing.T) {
	unixOnly(t)
	a := switchAgent(t, &fakeSwitcher{})
	a.own = unixUser(uint32(os.Getuid() + 1))
	run := t.TempDir()
	a.opt.NebulaRunDir = run
	b, err := json.Marshal(map[string]any{"written_ms": 1, "connects": []connstat.Connect{
		{TimeMs: 2000, Peer: "10.42.0.7", Name: "nas", DurationMs: 2300, Path: connstat.PathRelay,
			Remote: "192.0.2.1:4242", Tries: 4, OldAddress: false, Cause: connstat.CausePacket},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, connstat.FileName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	get := func(ctx context.Context) []*localv1.LocalConnect {
		t.Helper()
		r, err := l.GetStatus(ctx, connect.NewRequest(&localv1.GetStatusRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetConnects()
	}
	if got := get(stranger(4242, 100, 77)); len(got) != 0 {
		t.Errorf("another user of the socket: %d connects", len(got))
	}
	root := context.WithValue(withPeer(context.Background(), "root", unixUser(0)), callerKey{},
		caller{localUser: unixUser(0), pid: 1, start: 1})
	got := get(root)
	if len(got) != 1 || got[0].GetName() != "nas" || got[0].GetDurationMs() != 2300 || got[0].GetPath() != "relay" ||
		got[0].GetTries() != 4 || got[0].GetCause() != "packet" {
		t.Fatalf("root: %v", got)
	}
	a.state.JoinedBy = unixUser(4242).id
	if got := get(stranger(4242, 100, 77)); len(got) != 1 {
		t.Errorf("the user who joined: %d connects", len(got))
	}
	// No file (Nebula does not run, or an older magrathea nebula): no connects, no error.
	if err := os.Remove(filepath.Join(run, connstat.FileName)); err != nil {
		t.Fatal(err)
	}
	if got := get(root); len(got) != 0 {
		t.Errorf("without the file: %d connects", len(got))
	}
}

// TestListSentReportsCaller (S-493, SR-2026-12-23): the sent reports (the peers and the services of 24 hours) go only
// to root, the user of the agent and the user who joined, as the new tunnels of the status; another user of the
// socket gets an empty list.
func TestListSentReportsCaller(t *testing.T) {
	unixOnly(t)
	a := switchAgent(t, &fakeSwitcher{})
	a.own = unixUser(uint32(os.Getuid() + 1))
	a.sending.sent = []SentReport{{TimeMs: 1, Report: &signv1.DeviceReport{Seq: 1}}}
	l := &localService{a}
	get := func(ctx context.Context) int {
		t.Helper()
		r, err := l.ListSentReports(ctx, connect.NewRequest(&localv1.ListSentReportsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return len(r.Msg.GetReports())
	}
	if n := get(stranger(4242, 100, 77)); n != 0 {
		t.Errorf("another user of the socket: %d reports", n)
	}
	root := context.WithValue(withPeer(context.Background(), "root", unixUser(0)), callerKey{},
		caller{localUser: unixUser(0), pid: 1, start: 1})
	if n := get(root); n != 1 {
		t.Errorf("root: %d reports", n)
	}
	a.state.JoinedBy = unixUser(4242).id
	if n := get(stranger(4242, 100, 77)); n != 1 {
		t.Errorf("the user who joined: %d reports", n)
	}
}

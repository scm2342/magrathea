package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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

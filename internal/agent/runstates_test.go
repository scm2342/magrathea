package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/runstate"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"google.golang.org/protobuf/proto"
)

// TestPostureRunStates (S-430, SR-2026-12-18): the posture has the state of each WireGuard bridge and each service of
// the bundle, from the files of the supervisors (in the test folders, never the folders of the host), with the newest
// handshake of a bridge; a change of a state makes the next step send the report, a newer handshake does not.
func TestPostureRunStates(t *testing.T) {
	dir := t.TempDir()
	wg, svc := filepath.Join(dir, "wg"), filepath.Join(dir, "svc")
	for _, d := range []string{wg, svc} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		WGBridgeStatusDir: wg, ServicesStatusDir: svc, Now: func() time.Time { return now }})
	a.state = &State{DeviceID: "dev_1"}
	const bridge, identity = "wgb_01KABCDEFGHJKMNPQRSTVWXYZ0", "dsi_01KABCDEFGHJKMNPQRSTVWXYZ0"
	raw, err := proto.Marshal(&apiv1.ConfigBundle{ConfigVersion: 1,
		WireguardBridges: []*apiv1.WireGuardBridgeConfig{{BridgeId: bridge}},
		Services:         []*apiv1.ServiceConfig{{IdentityId: identity}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	runs := func() map[string]*apiv1.RunState {
		out := map[string]*apiv1.RunState{}
		for _, r := range a.posture(1).GetRuns() {
			out[r.GetKind()+"/"+r.GetId()] = r
		}
		return out
	}

	// No supervisor: the units do not run.
	got := runs()
	if b, s := got["wireguard-bridge/"+bridge], got["service/"+identity]; b.GetState() != runstate.Stopped ||
		s.GetState() != runstate.Stopped || len(got) != 2 {
		t.Fatalf("without the supervisors: %v", got)
	}

	// The bridge runs with a handshake; the proxy fails.
	wt := &runstate.Tracker{Dir: wg}
	wt.Started(bridge, now.Add(-time.Hour))
	st := &runstate.Tracker{Dir: svc}
	st.Exited(identity, 1, now)
	if err := wt.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(now); err != nil {
		t.Fatal(err)
	}
	status := func(handshake time.Time) {
		b, _ := json.Marshal(wgbridge.Status{BridgeID: bridge, TimeMs: now.UnixMilli(),
			Peers: []wgbridge.PeerReport{{ID: "wgp_1", HandshakeMs: handshake.UnixMilli()}}})
		if err := os.WriteFile(filepath.Join(wg, bridge+".json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	status(now.Add(-time.Minute))
	a.lastReport.Store(now.UnixMilli())
	a.checkRunStates()
	if a.lastReport.Load() != 0 {
		t.Error("a change of the states does not make the next step send the report")
	}
	got = runs()
	if b := got["wireguard-bridge/"+bridge]; b.GetState() != runstate.Runs ||
		b.GetContactMs() != now.Add(-time.Minute).UnixMilli() {
		t.Errorf("the bridge: %v", b)
	}
	if s := got["service/"+identity]; s.GetState() != runstate.Fails || s.GetReason() == "" {
		t.Errorf("the proxy: %v", s)
	}
	// A newer handshake only: no new report.
	status(now)
	a.lastReport.Store(now.UnixMilli())
	a.checkRunStates()
	if a.lastReport.Load() == 0 {
		t.Error("a new handshake makes a report")
	}
}

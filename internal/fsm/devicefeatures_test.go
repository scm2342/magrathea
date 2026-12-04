package fsm

import (
	"slices"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// withDeviceFeatures adds device features to this binary for the test.
func withDeviceFeatures(t testing.TB, fs ...string) {
	t.Helper()
	old := devfeature.Features
	devfeature.Features = append(slices.Clone(old), fs...)
	slices.Sort(devfeature.Features)
	t.Cleanup(func() { devfeature.Features = old })
}

// featureStep is a DeviceFeatureStep of the node with a freshness statement for the hour of ms, signed by by.
func (n *adminNet) featureStep(by sign.Signer, ms int64, features ...string) []byte {
	n.t.Helper()
	var version uint64
	if err := n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version); err != nil {
		n.t.Fatal(err)
	}
	body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(ms)))
	stmt, _ := sign.Sign(sign.PurposeFreshness, body, by)
	return n.nodeCommand(n.f.node, n.f.manifest.GetNodes()[0].GetId(), raftv1.CommandType_COMMAND_TYPE_DEVICE_FEATURE_STEP,
		&raftv1.DeviceFeatureStep{Freshness: stmt, Features: features})
}

// reportFeatures records a posture of the device with the features at the time ms.
func (n *adminNet) reportFeatures(device string, ms int64, features ...string) {
	n.t.Helper()
	p, _ := proto.Marshal(&apiv1.Posture{Features: features})
	mustApply(n.t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: device, ReportedMs: ms, Posture: p})))
}

func (n *adminNet) featurePhase(f string) (phase string, held bool, deadline int64) {
	n.t.Helper()
	st, err := loadDeviceFeature(ctx, n.db, n.f.payload.GetNetworkId(), f)
	if err != nil {
		n.t.Fatal(err)
	}
	return st.phase, st.held, st.deadlineMs
}

// TestDeviceFeatures (question 174): a device feature of the node gate goes to the notice at the quota of the
// active devices, and is enabled after the grace period, with the time of the freshness statements; hold, the
// ratchet, the settings and the enable at once.
func TestDeviceFeatures(t *testing.T) {
	const f, g, unknown = "device/test", "device/other", "device/unknown"
	old := devfeature.Features // only the features of this test (release 0.35 has device/consent)
	devfeature.Features = []string{g, f}
	t.Cleanup(func() { devfeature.Features = old })
	n := newAdminNet(t)
	n.enrollOther("web")
	n.enableAll() // the node reports Features(): also the device features
	var web string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'web'`).Scan(&web); err != nil {
		t.Fatal(err)
	}
	hour := time.Hour.Milliseconds()
	base := n.now - n.now%hour + hour
	n.reportFeatures(n.owner.device, n.now, f)
	n.reportFeatures(web, n.now)

	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.featureStep(other, base, f)), "freshness")
	wantReject(t, n.apply(n.featureStep(n.f.node, base, "op/1")), "not a device feature")

	// 1 of 2 devices: below the quota of 90 %.
	mustApply(t, n.apply(n.featureStep(n.f.node, base, f, unknown)))
	if p, _, _ := n.featurePhase(f); p != "waiting" {
		t.Fatalf("phase %s at 50 %% of the devices", p)
	}
	if c := count(t, n.db, "device_features"); c != 1 {
		t.Errorf("%d rows: the unknown feature is not in the node gate", c)
	}
	wantReject(t, n.apply(n.featureStep(n.f.node, base, f)), "not newer")

	// The settings: checks, risk high, then the quota 50 %.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceFeatureSettings{QuotaPercent: 40,
		GraceMs: DefaultDeviceFeatureGrace.Milliseconds()}), nil)), "quota")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceFeatureSettings{QuotaPercent: 50,
		GraceMs: hour}), nil)), "grace")
	settings := ops(&raftv1.SetDeviceFeatureSettings{QuotaPercent: 50, GraceMs: 48 * hour})
	if r := (&changeSet{net: &network{}}).operationsRisk(settings); r != RiskHigh {
		t.Errorf("risk of the settings: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, settings, nil)))
	if undo := n.lastUndo(); len(undo) != 1 || undo[0].GetSetDeviceFeatureSettings().GetQuotaPercent() != DefaultDeviceFeatureQuota {
		t.Errorf("undo of the settings: %v", undo)
	}

	// The quota is reached: the notice, with the deadline of the grace period.
	mustApply(t, n.apply(n.featureStep(n.f.node, base+hour, f)))
	p, _, deadline := n.featurePhase(f)
	if p != "notice" || deadline != base+hour+48*hour {
		t.Fatalf("phase %s, deadline %d (want notice, %d)", p, deadline, base+49*hour)
	}
	active, err := ActiveDeviceFeatures(ctx, n.db)
	if err != nil || len(active) != 1 || active[0].GetName() != f || active[0].GetPhase() != "notice" {
		t.Fatalf("active features %v, %v", active, err)
	}
	states, devices, err := DeviceFeatureStates(ctx, n.db, n.now)
	if err != nil || devices != 2 || len(states) != 2 || states[1].Name != f || states[1].With != 1 ||
		!slices.Equal(states[1].Lacking, []string{"web"}) {
		t.Fatalf("states %+v, %d devices, %v", states, devices, err)
	}

	// Held: the deadline passes, the notice stays; released: enabled.
	hold := ops(&raftv1.HoldDeviceFeature{Feature: f, Hold: true})
	if r := (&changeSet{net: &network{}}).operationsRisk(hold); r != RiskHigh {
		t.Errorf("risk of a hold: %v", r)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.HoldDeviceFeature{Feature: unknown, Hold: true}), nil)),
		"not a device feature")
	mustApply(t, n.apply(n.changeSet(n.owner, hold, nil)))
	mustApply(t, n.apply(n.featureStep(n.f.node, deadline+hour, f)))
	if p, held, _ := n.featurePhase(f); p != "notice" || !held {
		t.Fatalf("held: phase %s, held %v", p, held)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.HoldDeviceFeature{Feature: f}), nil)))
	mustApply(t, n.apply(n.featureStep(n.f.node, deadline+2*hour, f)))
	if p, _, _ := n.featurePhase(f); p != "enabled" {
		t.Fatalf("after the deadline: phase %s", p)
	}
	// The ratchet: an enabled feature can not be held, and stays enabled when the devices report less.
	wantReject(t, n.apply(n.changeSet(n.owner, hold, nil)), "ratchet")
	n.reportFeatures(n.owner.device, n.now+1)
	mustApply(t, n.apply(n.featureStep(n.f.node, deadline+3*hour, f)))
	if p, _, _ := n.featurePhase(f); p != "enabled" {
		t.Fatalf("the ratchet: phase %s", p)
	}

	// The enable at once: critical, with a warning; without the quota.
	enable := ops(&raftv1.EnableDeviceFeature{Feature: g})
	if r := (&changeSet{net: &network{}}).operationsRisk(enable); r != RiskCritical {
		t.Errorf("risk of the enable at once: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, enable, nil)))
	if p, _, _ := n.featurePhase(g); p != "enabled" {
		t.Fatalf("enable at once: phase %s", p)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, enable, nil)), "enabled already")
}

// TestDeviceFeaturesNodeGate: a device feature that an active node does not report stays out of the phases, and
// the operations refuse it with the nodes that lack it.
func TestDeviceFeaturesNodeGate(t *testing.T) {
	const f = "device/test"
	n := newAdminNet(t)
	n.enableAll() // the node reports the features without f
	withDeviceFeatures(t, f)
	hour := time.Hour.Milliseconds()
	mustApply(t, n.apply(n.featureStep(n.f.node, n.now-n.now%hour+hour, f)))
	if c := count(t, n.db, "device_features"); c != 0 {
		t.Errorf("%d rows for a feature that the node gate does not have", c)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: f}), nil)), "do not have")
}

// TestPostureFeatures: the features of a posture are stored sorted, without duplicates; malformed names are refused.
func TestPostureFeatures(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n.reportFeatures(n.owner.device, 10, "device/b", "device/a", "device/b")
	var fs string
	if err := n.db.QueryRow(`SELECT features FROM device_postures WHERE device_id = ?`, n.owner.device).Scan(&fs); err != nil ||
		fs != "device/a\ndevice/b" {
		t.Errorf("features %q, %v", fs, err)
	}
	p, _ := proto.Marshal(&apiv1.Posture{Features: []string{"a\nb"}})
	wantReject(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 20, Posture: p})),
		"malformed")
}

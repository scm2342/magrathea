package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestDeviceFeatureRefusal (question 174): the configuration tells the agents about a device feature in the notice;
// after it is enabled, a device without it gets no certificate (FailedPrecondition, "update necessary"), and an
// agent with it renews. ListFeatures shows the device features and the node gate.
func TestDeviceFeatureRefusal(t *testing.T) {
	const f = "device/test"
	old := devfeature.Features
	devfeature.Features = []string{f}
	t.Cleanup(func() { devfeature.Features = old })
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var netID, user string
	if err := e.state.QueryRow(`SELECT id FROM networks`).Scan(&netID); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Hour).UnixMilli()
	if _, err := e.state.Exec(`INSERT INTO device_features (network_id, feature, phase, notice_ms, deadline_ms)
		VALUES (?, ?, 'notice', ?, ?)`, netID, f, time.Now().UnixMilli(), deadline); err != nil {
		t.Fatal(err)
	}
	// A new index: the node builds the configurations again.
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	w, err := laptop.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if fs := w.Msg.GetConfig().GetDeviceFeatures(); len(fs) != 1 || fs[0].GetName() != f || fs[0].GetPhase() != "notice" ||
		fs[0].GetDeadlineMs() != deadline {
		t.Fatalf("device features of the configuration: %v", fs)
	}
	// In the notice: the old agent still renews.
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatalf("renewal in the notice: %v", err)
	}

	if _, err := e.state.Exec(`UPDATE device_features SET phase = 'enabled', enabled_ms = ?`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	_, err = laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "update necessary") ||
		!strings.Contains(err.Error(), f) {
		t.Fatalf("renewal without the enabled feature: %v", err)
	}
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true,
		Features: []string{f}})); err != nil {
		t.Fatalf("renewal with the feature: %v", err)
	}
	if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(func() *apiv1.EnrollRequest {
		req, _, _ := e.enrollRequest(e.makeUserToken(laptop, user, "auto"), "phone", nil)
		return req
	}())); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "update necessary") {
		t.Fatalf("enrollment without the feature: %v", err)
	}

	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListFeatures(sctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	m := resp.Msg
	if len(m.GetDeviceFeatures()) != 1 || m.GetDeviceFeatures()[0].GetPhase() != "enabled" || m.GetQuotaPercent() != 90 ||
		m.GetGraceMs() != (240*time.Hour).Milliseconds() {
		t.Errorf("device features: %v", m)
	}
	var names []string
	for _, nf := range m.GetNodeFeatures() {
		if !nf.GetEnabled() {
			t.Errorf("node feature %s: lacking %v", nf.GetName(), nf.GetLackingNodes())
		}
		names = append(names, nf.GetName())
	}
	for _, want := range []string{f, "cmd/32/1", "op/50", "op/51", "op/52"} {
		if !slices.Contains(names, want) {
			t.Errorf("node features %v: no %s", names, want)
		}
	}
}

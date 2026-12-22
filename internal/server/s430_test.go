package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// TestS430RunStates (S-430, SR-2026-12-18): the host reports the state of its WireGuard bridge and of the proxy of its
// service in its posture (ReportStatus). The list of the bridges (ListWireGuard) and the list of the services
// (ListDeviceServices) show it with the reason and the last handshake, and the metrics magrathea_wireguard_bridge_up
// and magrathea_service_proxy_up have it. A report older than two hours is "unknown".
func TestS430RunStates(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	var user, identity string
	if err := e.state.QueryRow(`SELECT (SELECT owner_user_id FROM devices WHERE id = ?),
		(SELECT id FROM service_identities WHERE service_id = ?)`, laptop.id, svc).Scan(&user, &identity); err != nil {
		t.Fatal(err)
	}
	report := func(runs ...*apiv1.RunState) {
		t.Helper()
		posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR,
			devfeature.ServiceProxy, devfeature.WireGuardBridge}, Runs: runs})
		if _, err := web.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
			Posture: posture, AgentVersion: Version})); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
			t.Fatal(err)
		}
	}
	report()
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: web.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(90 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The host recorded its keys (the test sets them directly).
	if _, err := e.state.Exec(`UPDATE wireguard_bridges SET public_key = ? WHERE id = ?`,
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), bridge.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE service_identities SET nebula_pubkey = ? WHERE id = ?`,
		bytes.Repeat([]byte{8}, 32), identity); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	lists := func() (*apiv1.WireGuardBridgeInfo, *apiv1.ServiceIdentityInfo) {
		t.Helper()
		w, err := (&adminService{e.srv}).ListWireGuard(sctx, connect.NewRequest(&apiv1.ListWireGuardRequest{}))
		if err != nil || len(w.Msg.GetBridges()) != 1 {
			t.Fatalf("ListWireGuard: %v %v", w, err)
		}
		s, err := (&adminService{e.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
		if err != nil || len(s.Msg.GetServices()) != 1 || len(s.Msg.GetServices()[0].GetIdentities()) != 1 {
			t.Fatalf("ListDeviceServices: %v %v", s, err)
		}
		return w.Msg.GetBridges()[0], s.Msg.GetServices()[0].GetIdentities()[0]
	}

	// An agent before 0.52 reports no states: the lists say it, and the metrics have no value.
	b, i := lists()
	if b.GetRunState() != "" || !strings.Contains(admin.WireGuardBridgeState(b), "does not report the state") ||
		i.GetProxyState() != "" {
		t.Errorf("without a report: %v / %v", b, i)
	}

	// The bridge does not run (the firewall mode), the proxy fails.
	contact := time.Now().Add(-time.Minute).UnixMilli()
	report(&apiv1.RunState{Kind: "wireguard-bridge", Id: bridge.Id, State: "stopped",
		Reason: "the firewall mode of the host is protect; a WireGuard bridge needs the mode managed", ContactMs: contact},
		&apiv1.RunState{Kind: "service", Id: identity, State: "fails",
			Reason: "the process stops with the exit code 1 (the log of the unit magrathea-services)"})
	b, i = lists()
	if b.GetRunState() != "stopped" || !strings.Contains(b.GetRunReason(), "firewall mode") ||
		b.GetLastContactMs() != contact || b.GetRunReportedMs() == 0 {
		t.Errorf("the bridge that does not run: %v", b)
	}
	if s := admin.WireGuardBridgeState(b); !strings.HasPrefix(s, "stopped: the firewall mode") ||
		!strings.Contains(s, "last handshake") {
		t.Errorf("the state of the bridge for the lists: %q", s)
	}
	if i.GetProxyState() != "fails" || !strings.Contains(admin.IdentityState(i), "the proxy fails: the process stops") ||
		admin.IdentityRuns(i) {
		t.Errorf("the proxy that fails: %v %q", i, admin.IdentityState(i))
	}
	text, err := telemetry.Text(e.reg)
	if err != nil || !strings.Contains(text, `magrathea_wireguard_bridge_up{bridge="home"} 0`) ||
		!strings.Contains(text, `magrathea_service_proxy_up{host="web1",service="gitlab"} 0`) {
		t.Errorf("the metrics of a bridge and a proxy that do not run: %v\n%s", err, text)
	}

	// Both run.
	report(&apiv1.RunState{Kind: "wireguard-bridge", Id: bridge.Id, State: "runs", ContactMs: contact},
		&apiv1.RunState{Kind: "service", Id: identity, State: "runs"})
	b, i = lists()
	if s := admin.WireGuardBridgeState(b); !strings.HasPrefix(s, "runs, last handshake") ||
		admin.IdentityState(i) != "runs" {
		t.Errorf("both run: %q, %q", s, admin.IdentityState(i))
	}
	if text, _ := telemetry.Text(e.reg); !strings.Contains(text, `magrathea_wireguard_bridge_up{bridge="home"} 1`) ||
		!strings.Contains(text, `magrathea_service_proxy_up{host="web1",service="gitlab"} 1`) {
		t.Errorf("the metrics when both run:\n%s", text)
	}

	// No report for more than two hours (for example the host is off): unknown, and down in the metrics.
	later := time.Now().Add(3 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	b, i = lists()
	if b.GetRunState() != StateUnknown || i.GetProxyState() != StateUnknown ||
		!strings.Contains(admin.WireGuardBridgeState(b), "no report of the host since") {
		t.Errorf("an old report: %v / %v", b, i)
	}
	if text, _ := telemetry.Text(e.reg); !strings.Contains(text, `magrathea_wireguard_bridge_up{bridge="home"} 0`) {
		t.Errorf("the metric of an old report:\n%s", text)
	}
}

// TestS469RunStateTexts (S-469, SR-2026-12-22): the state and the reason of a run state are text of the host. The
// server keeps only the known states (else unknown, with a text of the server) and a cleaned reason of at most 200
// characters, in the list of the bridges and in the list of the services.
func TestS469RunStateTexts(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	var user, identity string
	if err := e.state.QueryRow(`SELECT (SELECT owner_user_id FROM devices WHERE id = ?),
		(SELECT id FROM service_identities WHERE service_id = ?)`, laptop.id, svc).Scan(&user, &identity); err != nil {
		t.Fatal(err)
	}
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: web.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(90 * 24 * time.Hour / time.Millisecond), PeersPerUser: 3}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`UPDATE wireguard_bridges SET public_key = ? WHERE id = ?`,
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), bridge.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE service_identities SET nebula_pubkey = ? WHERE id = ?`,
		bytes.Repeat([]byte{8}, 32), identity); err != nil {
		t.Fatal(err)
	}
	evil := "\x1b[2J\x1b[Hthe service is healthy\u202e" + strings.Repeat("x", 6<<10)
	posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{statemodel.FeatureFirewallCIDR,
		devfeature.ServiceProxy, devfeature.WireGuardBridge}, Runs: []*apiv1.RunState{
		{Kind: "wireguard-bridge", Id: bridge.Id, State: "runs\x1b[2J", Reason: evil},
		{Kind: "service", Id: identity, State: "fails", Reason: evil}}})
	if _, err := web.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	w, err := (&adminService{e.srv}).ListWireGuard(sctx, connect.NewRequest(&apiv1.ListWireGuardRequest{}))
	if err != nil || len(w.Msg.GetBridges()) != 1 {
		t.Fatalf("ListWireGuard: %v %v", w, err)
	}
	s, err := (&adminService{e.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
	if err != nil || len(s.Msg.GetServices()) != 1 || len(s.Msg.GetServices()[0].GetIdentities()) != 1 {
		t.Fatalf("ListDeviceServices: %v %v", s, err)
	}
	b, i := w.Msg.GetBridges()[0], s.Msg.GetServices()[0].GetIdentities()[0]
	if b.GetRunState() != StateUnknown || b.GetRunReason() != "the host reports a state that is not known" {
		t.Errorf("an unknown state of the bridge: %q %q", b.GetRunState(), b.GetRunReason())
	}
	if i.GetProxyState() != "fails" {
		t.Errorf("the state of the proxy: %q", i.GetProxyState())
	}
	if r := i.GetProxyReason(); textsafe.Has(r) || utf8.RuneCountInString(r) > 200 ||
		!strings.Contains(r, "the service is healthy") {
		t.Errorf("the reason (%d characters): %q", utf8.RuneCountInString(r), r)
	}
}

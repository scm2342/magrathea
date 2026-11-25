package fsm

import (
	"fmt"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) rolloutCmd(t raftv1.CommandType, p proto.Message) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, n.f.node)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: t, Payload: s.Body,
		Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

// TestStagedRollout (plans/08 G7): a change of more than 20 hosts starts a rollout with 5 % canaries (service
// devices first); canary reports, the end (done or halted), continue; RolloutNow skips it.
func TestStagedRollout(t *testing.T) {
	n := newAdminNet(t)
	n.addProfileToken("fleet", "auto", 0)
	for i := range 25 {
		mustApply(t, n.apply(n.enroll("fleet", fmt.Sprintf("web%02d", i), nil)))
	}
	rollout := func() (start uint64, state, canaries, held string) {
		_ = n.db.QueryRow(`SELECT start_index, state, canaries, held FROM rollouts`).Scan(&start, &state, &canaries, &held)
		return
	}
	// A small change: no rollout.
	v2apply := func(list []*raftv1.Operation) Result {
		t.Helper()
		data, _ := n.propose(n.owner, list, v2{stepUp: true})
		return n.apply(data)
	}
	mustApply(t, v2apply(ops(n.group("small"))))
	if start, _, _, _ := rollout(); start != 0 {
		t.Fatal("a rollout for a small change")
	}
	mustApply(t, v2apply(ops(&raftv1.SetPolicy{Text: "allow from any to any tcp/22\n"})))
	start, state, canaries, held := rollout()
	cs := strings.Split(canaries, "\n")
	if start == 0 || state != "canary" || len(cs) != 2 || strings.Count(held, "\n") < 20 {
		t.Fatalf("rollout %d %s canaries %q held %d", start, state, canaries, strings.Count(held, "\n")+1)
	}
	var svc int
	_ = n.db.QueryRow(`SELECT count(*) FROM devices WHERE id IN (?, ?) AND owner_profile_id IS NOT NULL`, cs[0], cs[1]).Scan(&svc)
	if svc != 2 {
		t.Errorf("the canaries are not service devices: %v", cs)
	}
	report := func(dev string, ok bool) []byte {
		return n.rolloutCmd(raftv1.CommandType_COMMAND_TYPE_CANARY_REPORT, &raftv1.CanaryReport{StartIndex: start,
			DeviceId: dev, Ok: ok, Reason: "dead-man"})
	}
	wantReject(t, n.apply(report(n.owner.device, true)), "not a canary")
	mustApply(t, n.apply(report(cs[0], true)))
	mustApply(t, n.apply(report(cs[1], false)))
	mustApply(t, n.apply(report(cs[1], true))) // a failure stays
	var failed int
	_ = n.db.QueryRow(`SELECT count(*) FROM canary_reports WHERE ok = 0`).Scan(&failed)
	if failed != 1 {
		t.Errorf("%d failed canaries, want 1", failed)
	}
	end := func(state string) []byte {
		return n.rolloutCmd(raftv1.CommandType_COMMAND_TYPE_END_ROLLOUT, &raftv1.EndRollout{StartIndex: start, State: state,
			Reason: "a canary went back"})
	}
	if _, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.ContinueRollout{StartIndex: start}), n.now); err == nil ||
		!strings.Contains(err.Error(), "not halted") {
		t.Errorf("continue of a rollout in the canary phase: %v", err)
	}
	mustApply(t, n.apply(end("halted")))
	wantReject(t, n.apply(end("done")), "is halted")
	mustApply(t, v2apply(ops(&raftv1.ContinueRollout{StartIndex: start})))
	if _, state, _, _ := rollout(); state != "done" {
		t.Errorf("state %s after continue", state)
	}

	// RolloutNow: no canary phase.
	mustApply(t, v2apply(ops(&raftv1.SetPolicy{Text: "allow from any to any tcp/23\n"}, &raftv1.RolloutNow{})))
	if start, _, _, _ := rollout(); start != 0 {
		t.Errorf("a rollout with RolloutNow")
	}
}

// TestTelemetryExport (plans/12): the OTLP endpoint is https, or http for a loopback address.
func TestTelemetryExport(t *testing.T) {
	n := newAdminNet(t)
	for e, want := range map[string]string{"http://collector.example:4318": "http only", "https://u:p@c.example": "URL",
		"ftp://c.example": "https"} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetTelemetryExport{OtlpEndpoint: e}), nil)), want)
	}
	for _, e := range []string{"https://otel.example:4318", "http://127.0.0.1:4318", ""} {
		mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetTelemetryExport{OtlpEndpoint: e}), nil)))
	}
}

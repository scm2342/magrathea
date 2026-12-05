package fsm

import (
	"github.com/scm2342/magrathea/internal/hookevent"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestWebhookAddrRule (P-10): loopback, link-local, unspecified and multicast are refused, also as IPv4 in IPv6;
// private and public addresses are permitted.
func TestWebhookAddrRule(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false, "::": false,
		"224.0.0.1": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false,
		"10.0.0.5": true, "192.168.1.3": true, "fd00::5": true, "203.0.113.7": true, "2001:db8::1": true,
	} {
		if got := WebhookAddrPermitted(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
	for _, u := range []string{"http://example.com", "https://user:pw@example.com", "https://127.0.0.1",
		"https://[::1]:8443", "https://169.254.169.254", "https://", "https://example.com#x", "https://example.com/h",
		"https://example.com?q=1"} {
		if err := checkWebhookURL(u); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
	for _, u := range []string{"https://hooks.example.com", "https://10.0.0.5:8443"} {
		if err := checkWebhookURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// TestWebhook (release 0.33, plan 41 §2.3, ADR-0068, P-05, P-06): only an owner sets it (high); the checks of the
// events and the secret; the undo; the events of the subscribed kinds, with the claims marked as not verified; the
// lease of the sender (a credential node; not while another node has it); the deliveries; RecordAlert; remove.
func TestWebhook(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(by party, o ...any) []byte { return n.changeSetV2(by, ops(o...), v2{stepUp: true}) }
	refused := func(by party, o ...any) []byte {
		return n.changeSetV2(by, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	secret := make([]byte, 80)
	set := &raftv1.SetWebhook{Url: "https://hooks.example.com", Events: []string{EventAccessRequested, EventDevicePending},
		SealedSecret: secret, SealedUrl: secret}
	if r := (&changeSet{}).operationsRisk(ops(set)); r != RiskHigh {
		t.Errorf("risk: %v", r)
	}
	admin := n.addUser("ada", "admin")
	wantReject(t, n.apply(refused(admin, set)), "SetWebhook needs one of the roles")
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: set.Url, Events: []string{"x"}, SealedSecret: secret, SealedUrl: secret})), "unknown event")
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: set.Url, Events: []string{EventDevicePending, EventAccessRequested},
		SealedSecret: secret, SealedUrl: secret})), "sorted")
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: set.Url, SealedSecret: secret[:10], SealedUrl: secret})), "sealed secret")
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: "https://127.0.0.1", SealedSecret: secret, SealedUrl: secret})), "loopback")
	// S-72: the state has only the origin; the full URL (its path can be a credential) is sealed.
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: "https://hooks.example.com/T0/B1/xyz", SealedSecret: secret,
		SealedUrl: secret})), "origin")
	wantReject(t, n.apply(refused(n.owner, &raftv1.SetWebhook{Url: "https://hooks.example.com", SealedSecret: secret})), "sealed URL")
	mustApply(t, n.apply(change(n.owner, set)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetSetWebhook().GetRemove() {
		t.Errorf("the undo: %v", u)
	}
	count := func(kind string) int {
		var c int
		_ = n.db.QueryRow(`SELECT count(*) FROM webhook_events WHERE kind = ?`, kind).Scan(&c)
		return c
	}
	// An access request (subscribed): an event; its names are claims.
	mustApply(t, n.apply(change(n.owner, &raftv1.SetRequestAccess{On: true})))
	b := &apiv1.EnrollBody{Version: 1, DeviceName: "phone", NebulaPubkey: randKey(t), SigningPubkey: randKey(t)}
	body, _ := proto.Marshal(b)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
		&raftv1.RecordAccessRequest{RequestId: newID(t, ids.Access, n.f.now), EnrollBody: body,
			ClaimedName: "<b>*Dana*</b>", TimeMs: n.now})))
	events, err := WaitingWebhookEvents(ctx, n.db, n.f.payload.GetNetworkId(), 10)
	if err != nil || len(events) != 1 || events[0].Kind != EventAccessRequested || len(events[0].Objects) != 3 ||
		events[0].Objects[2].Verified || events[0].Objects[1].Name != "phone" {
		t.Fatalf("the events: %+v %v", events, err)
	}
	// A kind that is not subscribed: no event (an alert of a node).
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: EventLogDiverged, TimeMs: n.now})))
	if count(EventLogDiverged) != 0 {
		t.Error("an event of a kind that is not subscribed")
	}
	wantReject(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: "alert.other", TimeMs: n.now})), "unknown kind")
	// All kinds: the alert is an event.
	mustApply(t, n.apply(change(n.owner, &raftv1.SetWebhook{Url: set.Url, SealedSecret: secret, SealedUrl: secret})))
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: EventConfigRollback, TimeMs: n.now, ObjectId: "dev_x"})))
	if count(EventConfigRollback) != 1 {
		t.Error("no event of the alert")
	}
	// The lease and the deliveries: the credential node takes it; the IDs become delivered.
	step := func(until int64, delivered ...string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_WEBHOOK_STEP,
			&raftv1.WebhookStep{TimeMs: n.now, UntilMs: until, Delivered: delivered})
	}
	wantReject(t, n.apply(step(n.now+WebhookLease+1)), "5 minutes")
	mustApply(t, n.apply(step(n.now+60_000, events[0].ID)))
	if holder, _, _ := WebhookHolder(ctx, n.db, n.f.payload.GetNetworkId()); holder != n.nodeID() {
		t.Errorf("the holder: %q", holder)
	}
	var state string
	_ = n.db.QueryRow(`SELECT state FROM webhook_events WHERE id = ?`, events[0].ID).Scan(&state)
	if state != "delivered" {
		t.Errorf("the state of the delivered event: %q", state)
	}
	// A lease of a node that is not an active credential node is free (S-69; TestLeaseTime has the removed node).
	n.exec(`UPDATE webhook_lease SET node_id = 'nod_other'`)
	mustApply(t, n.apply(step(n.now+60_000)))
	// Remove: the waiting events go.
	mustApply(t, n.apply(change(n.owner, &raftv1.SetWebhook{Remove: true})))
	if w, ok, _ := LoadWebhook(ctx, n.db, n.f.payload.GetNetworkId()); ok || w != nil {
		t.Error("the webhook after remove")
	}
	var waiting int
	_ = n.db.QueryRow(`SELECT count(*) FROM webhook_events WHERE state = 'waiting'`).Scan(&waiting)
	if waiting != 0 {
		t.Errorf("%d waiting events after remove", waiting)
	}
	if !strings.HasPrefix(events[0].ID, "whe_") {
		t.Errorf("the event ID %q", events[0].ID)
	}
}

// TestWebhookKindGate (S-145): the kind consent.restricted of release 0.35 needs the gate check/fixes-0.35: a node of
// 0.34 refuses it, so before the gate the change set would give different replicas.
func TestWebhookKindGate(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	var features []string
	for _, f := range Features() {
		if f != FeatureFixes035 {
			features = append(features, f)
		}
	}
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.34.0",
		Features: features})))
	secret := make([]byte, 80)
	set := &raftv1.SetWebhook{Url: "https://hooks.example.com", Events: []string{EventConsentRestricted},
		SealedSecret: secret, SealedUrl: secret}
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(set), v2{stepUp: true, effects: make([]byte, 32)})), "check/fixes-0.35")
	n.enableAll()
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(set), v2{stepUp: true})))
}

// TestWebhookKindsHaveGates (S-145): each kind after the kinds of release 0.33 (the operation SetWebhook) has a gate.
func TestWebhookKindsHaveGates(t *testing.T) {
	base033 := []string{EventAccessRequested, hookevent.ConfigRollback, hookevent.LogDiverged, hookevent.OldVoter,
		hookevent.SignerRefused, hookevent.UnloggedCert, hookevent.ChangeProposed, EventDevicePending, hookevent.ScimHeld}
	for _, k := range WebhookKinds {
		if !slices.Contains(base033, k) && webhookKindGate[k] == "" {
			t.Errorf("the kind %q came after release 0.33 and has no gate (webhookKindGate)", k)
		}
	}
}

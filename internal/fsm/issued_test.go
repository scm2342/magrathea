package fsm

import (
	"bytes"
	"database/sql"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) issued(by sign.Signer, certs ...*raftv1.IssuedCert) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecordIssuedCerts{Certs: certs}, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS,
		Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

func TestRecordIssuedCerts(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	fp := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	cert := func(b byte, device string, notAfter int64) *raftv1.IssuedCert {
		return &raftv1.IssuedCert{Fingerprint: fp(b), DeviceId: device, NodeId: node, Kind: "operational",
			Groups: []string{"mg:member", "eng"}, NotBeforeMs: 1, NotAfterMs: notAfter}
	}
	dev := n.owner.device

	wantReject(t, n.apply(n.issued(n.owner.key, cert(1, dev, 10))), "signature")
	wantReject(t, n.apply(n.issued(n.f.node)), "0 certificates")
	for name, c := range map[string]*raftv1.IssuedCert{
		"fingerprint length": {Fingerprint: []byte{1}, NodeId: node, Kind: "operational", NotBeforeMs: 1, NotAfterMs: 2},
		"is not the signer":  {Fingerprint: fp(2), NodeId: "nod_other", Kind: "operational", NotBeforeMs: 1, NotAfterMs: 2},
		"kind":               {Fingerprint: fp(2), NodeId: node, Kind: "root", NotBeforeMs: 1, NotAfterMs: 2},
		"not_after":          {Fingerprint: fp(2), NodeId: node, Kind: "bootstrap", NotBeforeMs: 2, NotAfterMs: 2},
		"unknown device":     {Fingerprint: fp(2), DeviceId: "dev_gone", NodeId: node, Kind: "bootstrap", NotBeforeMs: 1, NotAfterMs: 2},
	} {
		wantReject(t, n.apply(n.issued(n.f.node, c)), name)
	}

	// A device certificate and a node certificate (no device); the same batch again changes nothing.
	nodeCert := cert(3, "", 50)
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, dev, 100), nodeCert)))
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, dev, 999))))
	var notAfter int64
	if err := n.db.QueryRow(`SELECT not_after_ms FROM issued_certs WHERE fingerprint = ?`, fp(1)).Scan(&notAfter); err != nil || notAfter != 100 {
		t.Errorf("not_after %d %v: the first record stays", notAfter, err)
	}
	if c := count(t, n.db, "issued_certs"); c != 2 {
		t.Errorf("%d issued certs", c)
	}
	if c := count(t, n.db, "issued_cert_groups"); c != 4 {
		t.Errorf("%d groups", c)
	}

	// A revoked device: a later certificate makes reuse_after later, an earlier one does not.
	n.addProfileToken("srv", "auto", 0)
	mustApply(t, n.apply(n.enroll("srv", "db", nil)))
	var db string
	_ = n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&db)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: db, State: "revoked"}), nil)))
	reuse := func() int64 {
		var r int64
		if err := n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = 17`).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := reuse()
	mustApply(t, n.apply(n.issued(n.f.node, cert(4, db, before-pki.ClockTolerance.Milliseconds()-1000))))
	if reuse() != before {
		t.Errorf("an earlier certificate changed reuse_after")
	}
	late := before + 3_600_000
	mustApply(t, n.apply(n.issued(n.f.node, cert(5, db, late))))
	if got, want := reuse(), late+pki.ClockTolerance.Milliseconds(); got != want {
		t.Errorf("reuse_after %d, want %d", got, want)
	}
	// The owner's device is active: its address is held, no change.
	var held int64
	_ = n.db.QueryRow(`SELECT count(*) FROM ip_allocations WHERE device_id = ? AND reuse_after_ms IS NULL`, dev).Scan(&held)
	if held != 1 {
		t.Error("the address of an active device changed")
	}
}

// TestIssueAnomalies (plans/02, question 99): a logged certificate with other groups or a longer lifetime than
// the state permits is an anomaly; a reported certificate that no log has is an anomaly until a log has it.
func TestIssueAnomalies(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	dev := n.owner.device
	var login string
	if err := n.db.QueryRow(`SELECT login FROM users WHERE id = ?`, n.owner.user).Scan(&login); err != nil {
		t.Fatal(err)
	}
	want, err := statemodel.Groups(ctx, n.db, dev, "", n.owner.user, login, true)
	if err != nil {
		t.Fatal(err)
	}
	fp := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	day := int64(24 * 3600_000)
	cert := func(b byte, groups []string, lifeMs int64) *raftv1.IssuedCert {
		return &raftv1.IssuedCert{Fingerprint: fp(b), DeviceId: dev, NodeId: node, Kind: "operational", Groups: groups,
			NotBeforeMs: 1000, NotAfterMs: 1000 + lifeMs}
	}
	anomaly := func(b byte) string {
		var reason string
		_ = n.db.QueryRow(`SELECT reason FROM issue_anomalies WHERE fingerprint = ?`, fp(b)).Scan(&reason)
		return reason
	}
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, want, day))))
	if r := anomaly(1); r != "" {
		t.Errorf("a correct certificate is an anomaly: %s", r)
	}
	mustApply(t, n.apply(n.issued(n.f.node, cert(2, append(slices.Clone(want), "admins"), day))))
	if r := anomaly(2); !strings.Contains(r, "groups") {
		t.Errorf("wrong groups: %q", r)
	}
	mustApply(t, n.apply(n.issued(n.f.node, cert(3, want, 30*day))))
	if r := anomaly(3); !strings.Contains(r, "lifetime") {
		t.Errorf("long lifetime: %q", r)
	}

	// Observed: a logged certificate is not an anomaly; an unlogged one is, until a log has it.
	var caFP []byte
	if err := n.db.QueryRow(`SELECT fingerprint FROM node_cas`).Scan(&caFP); err != nil {
		t.Fatal(err)
	}
	report := func(b byte) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.ReportUnloggedCert{Fingerprint: fp(b), Name: "x",
			IssuerCaFingerprint: caFP, FirstSeenMs: 1}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REPORT_UNLOGGED_CERT,
			Payload: s.Body, Signer: node, Signatures: s.Signatures})
		return data
	}
	wantReject(t, n.apply(report(1)), "in the issue log")
	// S-81 (SR-2026-12-03): with a webhook, the event of the anomaly has the time of the state, not first_seen (1 ms
	// here), so that the sender has its hour of retries.
	n.exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`)
	mustApply(t, n.apply(report(9)))
	if r := anomaly(9); !strings.Contains(r, "not in an issue log") {
		t.Fatalf("observed: %q", r)
	}
	var eventMs int64
	if err := n.db.QueryRow(`SELECT time_ms FROM webhook_events WHERE kind = 'alert.unlogged_certificate'`).Scan(&eventMs); err != nil ||
		eventMs < n.now-24*3600_000 {
		t.Errorf("the time of the webhook event: %d %v", eventMs, err)
	}
	mustApply(t, n.apply(n.issued(n.f.node, cert(9, want, day))))
	var resolved sql.NullInt64
	if err := n.db.QueryRow(`SELECT resolved_index FROM issue_anomalies WHERE fingerprint = ?`, fp(9)).Scan(&resolved); err != nil ||
		!resolved.Valid {
		t.Errorf("not resolved after the log: %v %v", resolved, err)
	}
}

// TestIssueLog (S-01a, release 0.18): the numbered lines of the signer, behind the gate. A missing number is an
// anomaly after IssueLogGrace (of the time of the lines), and the late line resolves it; two lines in the other
// sequence are not an anomaly. A line of another certificate or key, a number that came before, and a certificate
// without a line after lines are anomalies of the certificate.
func TestIssueLog(t *testing.T) {
	n := newAdminNet(t)
	node := n.nodeID()
	t0 := int64(1_800_000_000_000)
	line := func(by sign.Signer, b byte, seq uint64, ms int64) *raftv1.IssuedCert {
		c := &raftv1.IssuedCert{Fingerprint: bytes.Repeat([]byte{b}, 32), NodeId: node, Kind: "operational", NotBeforeMs: 1,
			NotAfterMs: ms + 1000}
		if by != nil {
			var err error
			if c.Line, err = sign.SignMessage(sign.PurposeIssueLog, &raftv1.IssueLine{Seq: seq, Fingerprint: c.GetFingerprint(),
				TimeMs: ms, NotAfterMs: c.GetNotAfterMs()}, by); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	open := func() []string {
		var out []string
		rows, err := n.db.Query(`SELECT reason FROM issue_anomalies WHERE resolved_index IS NULL ORDER BY reason`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r string
			_ = rows.Scan(&r)
			out = append(out, r)
		}
		return out
	}
	want := func(step string, parts ...string) {
		t.Helper()
		got := open()
		if len(got) != len(parts) {
			t.Fatalf("%s: anomalies %q, want %q", step, got, parts)
		}
		for i, p := range parts {
			if !strings.Contains(got[i], p) {
				t.Errorf("%s: anomaly %q, want %q", step, got[i], p)
			}
		}
	}
	// The gate is closed: a node of 0.17. The line is not checked.
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.17.0",
		Features: []string{"op/1"}})))
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 1, 1, t0))))
	if c := count(t, n.db, "issue_log_nodes"); c != 0 {
		t.Fatalf("before the gate: %d nodes", c)
	}
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.18.0",
		Features: Features()})))

	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 2, 2, t0), line(n.f.node, 3, 3, t0))))
	// 5 before 4 (two certificates at the same time): no anomaly.
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 5, 5, t0+1000))))
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 4, 4, t0+1000))))
	want("the other sequence")
	// 6 and 7 do not come; 8 waits for them until a line after IssueLogGrace.
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 8, 8, t0+2000))))
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 9, 9, t0+3000))))
	want("in the grace time")
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 10, 10, t0+2000+IssueLogGrace.Milliseconds()))))
	want("a gap", "misses the lines 6 to 7")
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 6, 6, t0+1500))))
	want("one of two late lines", "misses the lines 6 to 7")
	mustApply(t, n.apply(n.issued(n.f.node, line(n.f.node, 7, 7, t0+1500))))
	want("the late lines")

	// Anomalies of the certificate.
	other, _, _ := sign.GenerateEd25519()
	wrong := line(n.f.node, 21, 11, t0+5000)
	wrong.Fingerprint = bytes.Repeat([]byte{22}, 32)
	mustApply(t, n.apply(n.issued(n.f.node, wrong, line(other, 23, 11, t0+5000), line(n.f.node, 24, 3, t0+5000),
		line(nil, 25, 0, t0+5000))))
	want("the certificates", "no numbered line", "the number 3 of the line came before", "does not verify",
		"the numbered line is of another certificate")
	var next int64
	if err := n.db.QueryRow(`SELECT next_seq FROM issue_log_nodes WHERE node_id = ?`, node).Scan(&next); err != nil || next != 11 {
		t.Errorf("the next number %d %v", next, err)
	}
}

package gui

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestReadableFields (the gallery review, finding 3): the details of a row and the operations of a change set are
// fields with readable values, not JSON: an enum without its prefix, a time in milliseconds as a date, JSON in a
// string indented, a text with lines as a block (a CEL rule of MCP showed "\n").
func TestReadableFields(t *testing.T) {
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.Local)
	got := map[string]field{}
	for _, f := range msgFields(&apiv1.Device{Id: "dev_1", Name: "laptop", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE,
		LastSeenMs: at.UnixMilli()}, nil) {
		got[f.Name] = f
	}
	for name, want := range map[string]string{"name": "laptop", "state": "active", "last seen": "2026-11-27 12:00:00"} {
		if got[name].Value != want {
			t.Errorf("%s: %q, want %q (%v)", name, got[name].Value, want, got)
		}
	}
	ev := msgFields(&apiv1.AuditEvent{Action: "policy.set", DetailsJson: `{"text":"a\nb","n":1}`}, nil)
	if f := find(ev, "details.text"); !f.Block || f.Value != "a\nb" || find(ev, "details.n").Value != "1" {
		t.Errorf("details_json: %+v", ev)
	}
	op := opView(admin.Op(&raftv1.SetIdentityRules{Text: "rule a\n  when b"}), admin.Names{})
	if op.Kind != "Set identity rules" || len(op.Fields) != 1 || !op.Fields[0].Block || op.Fields[0].Value != "rule a\n  when b" {
		t.Errorf("operation: %+v", op)
	}
	// An operation shows its zero values too: "relay off" is a change.
	op = opView(admin.Op(&raftv1.SetNodeRelay{NodeId: "nod_1", Relay: false}), admin.Names{"nod_1": "n1"})
	if f := find(op.Fields, "relay"); f.Value != "no" || find(op.Fields, "node id").Value != "n1 (nod_1)" {
		t.Errorf("relay off: %+v", op)
	}
}

func find(fs []field, name string) field {
	for _, f := range fs {
		if f.Name == name {
			return f
		}
	}
	return field{}
}

// TestChangeSetReadable: the Changes page shows the operations as fields; a multi-line rule keeps its lines.
func TestChangeSetReadable(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.extraOp = admin.Op(&raftv1.SetIdentityRules{Text: "allow\nwhen x"})
	b := e.req("GET", "/changes", nil, nil).Body.String()
	if strings.Contains(b, `{&#34;`) || strings.Contains(b, `\n`) || !strings.Contains(b, "Set identity rules") ||
		!strings.Contains(b, "allow\nwhen x") || !strings.Contains(b, "laptop (dev_laptop)") {
		t.Fatalf("the operations: %s", b)
	}
}

// TestReviewValues (S-94, S-95; SR-2026-12-04): the review of an approval shows each duration complete (the old
// format cut "30m" to "3"), and keys and pins as base64 (not "32 bytes"). A duration of a form reads back the same.
func TestReviewValues(t *testing.T) {
	for d, want := range map[time.Duration]string{
		10 * time.Second: "10s", 30 * time.Minute: "30m", 10 * time.Minute: "10m", 90 * time.Minute: "1h30m",
		2 * time.Hour: "2h", 90 * time.Second: "1m30s", 48 * time.Hour: "2d", 500 * time.Millisecond: "500ms",
	} {
		got := duration(d.Milliseconds())
		if got != want {
			t.Errorf("duration %v: %q, want %q", d, got, want)
		}
		if back, err := parseDuration(got, 0); err != nil || back != d {
			t.Errorf("duration %v: %q reads back as %v, %v", d, got, back, err)
		}
	}
	pub := []byte{0xff, 0x01, 0x02, 0x03, 0xfe, 0x7f, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90,
		0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa}
	op := opView(admin.Op(&raftv1.AddUnmanagedDevice{DeviceId: "dev_1", Name: "simon", NebulaPubkey: pub,
		LifetimeMs: (30 * time.Minute).Milliseconds()}), admin.Names{})
	if f := find(op.Fields, "nebula pubkey"); f.Value != base64.StdEncoding.EncodeToString(pub) {
		t.Errorf("the key in the review: %q (%+v)", f.Value, op.Fields)
	}
	if f := find(op.Fields, "lifetime"); f.Value != "30 min" { // the gallery review L5: the format of the lists
		t.Errorf("the lifetime in the review: %q", f.Value)
	}
}

// TestUnsignedFields: a uint64 field (the number of an audit event) shows as a number; Value.Int panicked for it
// (the VM test gui: the audit page of the web GUI stopped with a panic).
func TestUnsignedFields(t *testing.T) {
	fs := msgFields(&apiv1.AuditEvent{Action: "policy.set", Seq: 7}, nil)
	if f := find(fs, "seq"); f.Value != "7" {
		t.Errorf("seq: %+v", fs)
	}
}

package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) dnsRecord(name, typ, value string) *raftv1.PutDNSRecord {
	return &raftv1.PutDNSRecord{Id: newID(n.t, ids.DNSRecord, n.f.now), Name: name, Type: typ, Value: value, TtlS: 300}
}

func (n *adminNet) dnsRows() string {
	n.t.Helper()
	rows, err := n.db.Query(`SELECT name, type, value, ttl_s FROM dns_records ORDER BY name, type, value`)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	out := ""
	for rows.Next() {
		var name, typ, value string
		var ttl int
		if err := rows.Scan(&name, &typ, &value, &ttl); err != nil {
			n.t.Fatal(err)
		}
		out += name + " " + typ + " " + value + " " + string(rune('0'+ttl/100)) + ";"
	}
	return out
}

func (n *adminNet) lastUndo() []*raftv1.Operation {
	n.t.Helper()
	var raw []byte
	if err := n.db.QueryRow(`SELECT undo FROM revisions ORDER BY number DESC LIMIT 1`).Scan(&raw); err != nil || raw == nil {
		n.t.Fatalf("undo: %v", err)
	}
	l := &raftv1.OperationList{}
	if err := proto.Unmarshal(raw, l); err != nil {
		n.t.Fatal(err)
	}
	return l.GetOperations()
}

// TestDNSRecords: admin records of the overlay zone (plans/21, question 89): the checks, the roles, replace and
// delete, and the undo operations.
func TestDNSRecords(t *testing.T) {
	n := newAdminNet(t)
	plain := n.addUser("pat")

	gitlab := n.dnsRecord("gitlab", "A", "10.87.0.30")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(gitlab, n.dnsRecord("gitlab", "AAAA", "fd00::1e"),
		n.dnsRecord("docs", "CNAME", "gitlab.home.internal.")), nil)))
	if got, want := n.dnsRows(), "docs CNAME gitlab.home.internal 3;gitlab A 10.87.0.30 3;gitlab AAAA fd00::1e 3;"; got != want {
		t.Fatalf("records %q, want %q", got, want)
	}

	for _, c := range []struct {
		rec  *raftv1.PutDNSRecord
		want string
	}{
		{n.dnsRecord("Git_Lab", "A", "10.87.0.31"), "labels of a-z"},
		{n.dnsRecord("ci.", "A", "10.87.0.31"), "labels of a-z"},
		{n.dnsRecord("ci", "A", "fd00::1"), "not an IPv4 address"},
		{n.dnsRecord("ci", "AAAA", "10.87.0.31"), "not an IPv6 address"},
		{n.dnsRecord("ci", "MX", "mail"), "type \"MX\""},
		{n.dnsRecord("ci", "CNAME", "ci.home.internal"), "points to itself"},
		{n.dnsRecord("ci", "CNAME", "not a name"), "is not a DNS name"},
		{n.dnsRecord("gitlab", "CNAME", "example.org"), "a CNAME can not be together"},
		{n.dnsRecord("docs", "A", "10.87.0.32"), "a CNAME can not be together"},
		{n.dnsRecord("gitlab", "A", "10.87.0.30"), "exists"},
		{&raftv1.PutDNSRecord{Id: newID(t, ids.DNSRecord, n.f.now), Name: "ci", Type: "A", Value: "10.87.0.31"}, "TTL 0"},
		{&raftv1.PutDNSRecord{Id: "grp_x", Name: "ci", Type: "A", Value: "10.87.0.31", TtlS: 60}, "ID"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.rec), nil)), c.want)
	}
	// Only owners and admins.
	wantReject(t, n.apply(n.changeSet(plain, ops(n.dnsRecord("pat", "A", "10.87.0.40")), nil)), "PutDNSRecord needs")
	wantReject(t, n.apply(n.changeSet(plain, ops(&raftv1.DeleteDNSRecord{Id: gitlab.Id}), nil)), "DeleteDNSRecord needs")

	// Replace (the same ID); the undo restores the old record.
	moved := proto.Clone(gitlab).(*raftv1.PutDNSRecord)
	moved.Value, moved.TtlS = "10.87.0.33", 600
	mustApply(t, n.apply(n.changeSet(n.owner, ops(moved), nil)))
	if got := n.dnsRows(); got != "docs CNAME gitlab.home.internal 3;gitlab A 10.87.0.33 6;gitlab AAAA fd00::1e 3;" {
		t.Fatalf("after replace: %q", got)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, n.lastUndo(), nil)))
	if got := n.dnsRows(); got != "docs CNAME gitlab.home.internal 3;gitlab A 10.87.0.30 3;gitlab AAAA fd00::1e 3;" {
		t.Fatalf("after the undo of the replace: %q", got)
	}

	// Delete; the undo adds the record again; a missing record is refused.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteDNSRecord{Id: gitlab.Id}), nil)))
	if got := n.dnsRows(); got != "docs CNAME gitlab.home.internal 3;gitlab AAAA fd00::1e 3;" {
		t.Fatalf("after delete: %q", got)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteDNSRecord{Id: gitlab.Id}), nil)), "no DNS record")
	mustApply(t, n.apply(n.changeSet(n.owner, n.lastUndo(), nil)))
	if got := n.dnsRows(); got != "docs CNAME gitlab.home.internal 3;gitlab A 10.87.0.30 3;gitlab AAAA fd00::1e 3;" {
		t.Fatalf("after the undo of the delete: %q", got)
	}
	// The undo of a new record deletes it.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("ci", "A", "10.87.0.31")), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, n.lastUndo(), nil)))
	if got := n.dnsRows(); got != "docs CNAME gitlab.home.internal 3;gitlab A 10.87.0.30 3;gitlab AAAA fd00::1e 3;" {
		t.Fatalf("after the undo of an add: %q", got)
	}
}

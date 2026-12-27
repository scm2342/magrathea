package fsm

import (
	"encoding/binary"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
)

const s592Day = int64(24 * 3600_000)

// s592Net has the certificates of the tests of S-592.
type s592Net struct {
	*adminNet
	next uint32
}

func (n *s592Net) cert(device, kind, subject string, notBefore, notAfter int64, groups ...string) *raftv1.IssuedCert {
	n.next++
	return &raftv1.IssuedCert{Fingerprint: binary.BigEndian.AppendUint32(make([]byte, 28), n.next), DeviceId: device,
		NodeId: n.nodeID(), Kind: kind, SubjectId: subject, Groups: groups, NotBeforeMs: notBefore, NotAfterMs: notAfter}
}

func (n *s592Net) has(c *raftv1.IssuedCert) bool {
	n.t.Helper()
	var rows, groups int
	if err := n.db.QueryRow(`SELECT (SELECT count(*) FROM issued_certs WHERE fingerprint = ?1),
		(SELECT count(*) FROM issued_cert_groups WHERE fingerprint = ?1)`, c.GetFingerprint()).Scan(&rows, &groups); err != nil {
		n.t.Fatal(err)
	}
	if want := rows * len(c.GetGroups()); groups != want {
		n.t.Errorf("certificate %x: %d groups, want %d", c.GetFingerprint()[28:], groups, want)
	}
	return rows == 1
}

// later moves the time of the state to ms: the time of an entry counts from the next entry.
func (n *s592Net) later(ms int64) {
	n.t.Helper()
	n.now = ms
	mustApply(n.t, n.apply(n.issued(n.f.node, n.cert("", "operational", "", ms-1, ms+s592Day))))
}

// TestS592OldCertRows (S-592): a batch of the issue log removes the certificates that ended more than 7 days before the
// time of the state, with their groups. The newest certificate of each device, node, kind and identity stays, because
// the end of a revoked address, the views and the idle limit read it. A second state machine has the same state. A node
// of an older release (without the gate check/fixes-0.57) keeps all rows.
func TestS592OldCertRows(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := &s592Net{adminNet: newAdminNet(t)}
			if gate {
				n.enableAll()
			} else {
				n.oldNode(featureFixes057)
			}
			dev, t0 := n.owner.device, n.now
			old := map[string]*raftv1.IssuedCert{
				"bootstrap of a device": n.cert(dev, "bootstrap", "", t0, t0+1000, "mg:bootstrap"),
				"device":                n.cert(dev, "operational", "", t0+1, t0+1000, "eng", "mg:member"),
				"node":                  n.cert("", "operational", "", t0, t0+1000, "mg:lighthouse"),
				"identity":              n.cert(dev, "operational", "svi_1", t0, t0+1000, policy.GroupDeviceService),
				"bridge":                n.cert(dev, "operational", "", t0, t0+1000, policy.GroupWireGuardBridge),
			}
			newest := map[string]*raftv1.IssuedCert{
				"bootstrap of a device":  n.cert(dev, "bootstrap", "", t0+10, t0+2000, "mg:bootstrap"),
				"device, the last end":   n.cert(dev, "operational", "", t0+10, t0+3000, "eng"),
				"device, the last start": n.cert(dev, "operational", "", t0+20, t0+2000, "eng"),
				"node":                   n.cert("", "operational", "", t0+10, t0+2000, "mg:lighthouse"),
				"identity":               n.cert(dev, "operational", "svi_1", t0+10, t0+2000, policy.GroupDeviceService),
				"bridge":                 n.cert(dev, "operational", "", t0+30, t0+4000, policy.GroupWireGuardBridge),
			}
			for _, m := range []map[string]*raftv1.IssuedCert{old, newest} {
				for _, c := range m {
					mustApply(t, n.apply(n.issued(n.f.node, c)))
				}
			}
			lastNode := newest["node"]
			delete(newest, "node") // later() adds a newer one

			// Before the 7 days, and at a time that only the sender claims: all rows stay.
			n.later(t0 + 7*s592Day - 1000)
			n.later(t0 + 7*s592Day - 500)
			for name, c := range old {
				if !n.has(c) {
					t.Errorf("%s: removed before the 7 days", name)
				}
			}

			n.later(t0 + 8*s592Day)
			n.later(t0 + 8*s592Day + 1000)
			for name, c := range old {
				if n.has(c) == gate {
					t.Errorf("%s: in the state %v; the gate is %v", name, gate, gate)
				}
			}
			if n.has(lastNode) == gate {
				t.Errorf("the older certificate of the node: in the state %v; the gate is %v", gate, gate)
			}
			for name, c := range newest {
				if !n.has(c) {
					t.Errorf("%s: the newest certificate is not in the state", name)
				}
			}

			// The same entries on a second state machine give the same state.
			m, db := newFSM(t, n.m.cfg.NetworkFingerprint)
			for i, data := range n.log {
				if _, err := m.Apply(ctx, uint64(i+1), 1, data); err != nil {
					t.Fatal(err)
				}
			}
			a, err := StateHash(ctx, n.db)
			if err != nil {
				t.Fatal(err)
			}
			if b, err := StateHash(ctx, db); err != nil {
				t.Fatal(err)
			} else if gate && a != b { // the older node is a row that the test wrote
				t.Error("the second state machine has a different state")
			}
		})
	}
}

// TestS592Limit: one entry removes at most maxRemovedCerts rows, more than a batch can add: the first removal of a large
// state does not stop the state machine for a long time.
func TestS592Limit(t *testing.T) {
	n := &s592Net{adminNet: newAdminNet(t)}
	n.enableAll()
	t0, total := n.now, 0
	for range 3 {
		var batch []*raftv1.IssuedCert
		for range MaxIssuedCertsBatch {
			total++
			batch = append(batch, n.cert(n.owner.device, "operational", "", t0+int64(total), t0+1000+int64(total)))
		}
		mustApply(t, n.apply(n.issued(n.f.node, batch...)))
	}
	left := func() (c int) {
		if err := n.db.QueryRow(`SELECT count(*) FROM issued_certs WHERE device_id = ?`, n.owner.device).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	n.later(t0 + 9*s592Day) // the time of the state is still the time before
	if c := left(); c != total {
		t.Fatalf("%d rows, want %d: the time of the sender does not count", c, total)
	}
	n.later(t0 + 9*s592Day + 1000)
	if c := left(); c != total-maxRemovedCerts {
		t.Errorf("%d rows after one entry, want %d", c, total-maxRemovedCerts)
	}
	n.later(t0 + 9*s592Day + 2000)
	if c := left(); c != 1 {
		t.Errorf("%d rows after two entries, want only the newest", c)
	}
}

// TestS592LateBatch: a node sends a batch again after its rows were removed (it stopped before it marked them): the
// lines are not an anomaly, and the rows do not come back. An old line that did not come before is still checked.
func TestS592LateBatch(t *testing.T) {
	n := &s592Net{adminNet: newAdminNet(t)}
	n.enableAll()
	t0 := n.now
	line := func(c *raftv1.IssuedCert, seq uint64) *raftv1.IssuedCert {
		var err error
		if c.Line, err = sign.SignMessage(sign.PurposeIssueLog, &raftv1.IssueLine{Seq: seq, Fingerprint: c.GetFingerprint(),
			TimeMs: c.GetNotBeforeMs(), NotAfterMs: c.GetNotAfterMs()}, n.f.node); err != nil {
			t.Fatal(err)
		}
		return c
	}
	node := func(seq uint64, notAfter int64) *raftv1.IssuedCert {
		return line(n.cert("", "operational", "", notAfter-1000, notAfter), seq)
	}
	c1, c2 := node(1, t0+1000), node(2, t0+2000)
	c3 := node(3, t0+30*s592Day)
	mustApply(t, n.apply(n.issued(n.f.node, c1, c2)))
	n.now = t0 + 9*s592Day
	mustApply(t, n.apply(n.issued(n.f.node, c3)))
	mustApply(t, n.apply(n.issued(n.f.node, node(4, n.now+s592Day+1))))
	if n.has(c1) || n.has(c2) {
		t.Fatal("the old rows are in the state")
	}
	if !n.has(c3) {
		t.Fatal("a certificate that did not end is not in the state: the blocklist needs it")
	}
	mustApply(t, n.apply(n.issued(n.f.node, c1, c2)))
	if n.has(c1) || n.has(c2) {
		t.Error("the old rows came back")
	}
	if a := count(t, n.db, "issue_anomalies"); a != 0 {
		t.Errorf("%d anomalies after a batch that came again, want 0", a)
	}
	// The number 2 with a certificate that did not end: a copy of the signer (S-01a).
	mustApply(t, n.apply(n.issued(n.f.node, node(2, n.now+s592Day+2))))
	if a := count(t, n.db, "issue_anomalies"); a != 1 {
		t.Errorf("%d anomalies after a number that came two times, want 1", a)
	}
	// An old certificate that comes for the first time without a line: checked, then removed.
	late := n.cert("", "operational", "", t0, t0+500)
	mustApply(t, n.apply(n.issued(n.f.node, late)))
	if a := count(t, n.db, "issue_anomalies"); a != 2 || n.has(late) {
		t.Errorf("%d anomalies (want 2), in the state %v (want false)", a, n.has(late))
	}
}

package fsm

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// backupStep is a BACKUP_STEP of the node with a freshness statement for the hour of ms.
func (n *adminNet) backupStep(ms int64) []byte {
	n.t.Helper()
	var version uint64
	if err := n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version); err != nil {
		n.t.Fatal(err)
	}
	body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(ms)))
	stmt, _ := sign.Sign(sign.PurposeFreshness, body, n.f.node)
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_BACKUP_STEP, &raftv1.BackupStep{Freshness: stmt})
}

// s3Target is a valid S3 target with the name.
func (n *adminNet) s3Target(name string) *raftv1.BackupTarget {
	return &raftv1.BackupTarget{Id: newID(n.t, ids.BackupTarget, n.f.now), Name: name, Kind: TargetS3,
		Endpoint: "https://s3.example.org", Region: "eu-central-1", Bucket: "backups", Prefix: "magrathea/",
		AccessKey: "AKIAEXAMPLE", ObjectLock: true, SealedSecret: bytes.Repeat([]byte{1}, 48)}
}

// targetState returns "active", "credentials-missing", "pending" (only a change that waits) or "" (none); with a
// change that waits for an applied target: the state of the applied target and "+pending".
func (n *adminNet) targetState(id string) string {
	var state string
	_ = n.db.QueryRow(`SELECT state FROM backup_targets WHERE id = ?`, id).Scan(&state)
	var w int
	_ = n.db.QueryRow(`SELECT count(*) FROM pending_activations WHERE object_id = ?`, id).Scan(&w)
	switch {
	case w > 0 && state == "":
		return "pending"
	case w > 0:
		return state + "+pending"
	}
	return state
}

// TestBackupTarget (plan 44 §3.1, question 373): the rules of a target; an owner sets it; the spool target applies at
// once, a remote target waits; at most 4 targets; the names are unique; the risk classes.
func TestBackupTarget(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	set := func(tg *raftv1.BackupTarget) []byte {
		return n.changeSet(n.owner, ops(&raftv1.SetBackupTarget{Target: tg}), nil)
	}
	edit := func(f func(*raftv1.BackupTarget)) *raftv1.BackupTarget {
		tg := n.s3Target("s3")
		f(tg)
		return tg
	}
	for _, c := range []struct {
		edit func(*raftv1.BackupTarget)
		want string
	}{
		{func(t *raftv1.BackupTarget) { t.Endpoint = "http://s3.example.org" }, "https://"},
		{func(t *raftv1.BackupTarget) { t.Endpoint = "https://u:p@s3.example.org" }, "user information"},
		{func(t *raftv1.BackupTarget) { t.Endpoint = "https://s3.example.org?x=1" }, "query"},
		{func(t *raftv1.BackupTarget) { t.Endpoint = "https://127.0.0.1" }, "loopback"},
		{func(t *raftv1.BackupTarget) { t.Endpoint = "https://[fe80::1]" }, "link-local"},
		{func(t *raftv1.BackupTarget) { t.Endpoint = "https://s3.example.org/bucket" }, "without a path"},
		{func(t *raftv1.BackupTarget) { t.Bucket = "a/b" }, "bucket"},
		{func(t *raftv1.BackupTarget) { t.Prefix = "a%2fb" }, "prefix"},
		{func(t *raftv1.BackupTarget) { t.Prefix = "../x" }, "prefix"},
		{func(t *raftv1.BackupTarget) { t.Name = "Bad Name" }, "name"},
		{func(t *raftv1.BackupTarget) { t.Name = BackupRecipientsID }, "reserved"}, // S-153
		{func(t *raftv1.BackupTarget) { t.SealedSecret = []byte("short") }, "sealed secret"},
		{func(t *raftv1.BackupTarget) { t.AccessKey = "" }, "access key"},
		{func(t *raftv1.BackupTarget) { t.Kind = "git" }, "kind"},
		{func(t *raftv1.BackupTarget) { t.Id = "dev_x" }, "backup target ID"},
		{func(t *raftv1.BackupTarget) { t.CaPem = "not pem" }, "PEM"},
		{func(t *raftv1.BackupTarget) {
			t.Kind, t.Endpoint, t.Region, t.Bucket, t.Prefix, t.ObjectLock = TargetWebDAV, "https://dav.example.org/backups", "", "", "", false
		}, "ends with /"},
		{func(t *raftv1.BackupTarget) {
			t.Kind, t.Endpoint, t.Region, t.Bucket, t.Prefix, t.ObjectLock = TargetSpool, "", "", "", "", false
		}, "only a name"},
	} {
		wantReject(t, n.apply(set(edit(c.edit))), c.want)
	}
	// Only an owner.
	admin := n.addUser("carol", "admin")
	wantReject(t, n.apply(n.changeSet(admin, ops(&raftv1.SetBackupTarget{Target: n.s3Target("s3")}), nil)), "role")

	// The risk classes (question 373).
	spool := &raftv1.BackupTarget{Id: newID(t, ids.BackupTarget, n.f.now), Name: "spool", Kind: TargetSpool}
	for _, c := range []struct {
		op   any
		want Risk
	}{
		{&raftv1.SetBackupTarget{Target: n.s3Target("x")}, RiskCritical},
		{&raftv1.SetBackupTarget{Target: spool}, RiskHigh},
		{&raftv1.RemoveBackupTarget{Id: spool.Id}, RiskHigh},
		{&raftv1.SetBackupPolicy{}, RiskHigh},
		{&raftv1.CancelBackupTarget{Id: spool.Id}, RiskMedium},
	} {
		if r := (&changeSet{}).operationsRisk(ops(c.op)); r != c.want {
			t.Errorf("the risk of %T: %v, want %v", c.op, r, c.want)
		}
	}

	// The spool target applies at once; a remote target waits.
	mustApply(t, n.apply(set(spool)))
	if s := n.targetState(spool.Id); s != "active" {
		t.Fatalf("spool: %q", s)
	}
	s3 := n.s3Target("s3")
	mustApply(t, n.apply(set(s3)))
	if s := n.targetState(s3.Id); s != "pending" {
		t.Fatalf("s3: %q", s)
	}
	dav := &raftv1.BackupTarget{Id: newID(t, ids.BackupTarget, n.f.now), Name: "dav", Kind: TargetWebDAV,
		Endpoint: "https://192.168.1.20:8443/backups/", AccessKey: "magrathea", SealedSecret: bytes.Repeat([]byte{2}, 48)}
	mustApply(t, n.apply(set(dav)))
	// The names are unique, also against a target that waits; the kind of a target does not change.
	taken := n.s3Target("s3")
	wantReject(t, n.apply(set(taken)), "taken")
	wantReject(t, n.apply(set(&raftv1.BackupTarget{Id: spool.Id, Name: "spool", Kind: TargetS3, Endpoint: "https://a.example.org",
		Region: "r", Bucket: "b", AccessKey: "k", SealedSecret: bytes.Repeat([]byte{1}, 48)})), "remove it")
	// At most 4 targets (the applied ones and the new ones that wait).
	mustApply(t, n.apply(set(n.s3Target("four"))))
	wantReject(t, n.apply(set(n.s3Target("five"))), "at most 4")
	// The removal of a target that waits, and of an applied one.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveBackupTarget{Id: s3.Id}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveBackupTarget{Id: spool.Id}), nil)))
	if n.targetState(s3.Id)+n.targetState(spool.Id) != "" {
		t.Fatalf("after the removal: %q %q", n.targetState(s3.Id), n.targetState(spool.Id))
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveBackupTarget{Id: s3.Id}), nil)), "no target")
}

// TestBackupWaiting (plan 44 §3.3, questions 331 to 333 and 372): a remote target applies after the waiting time,
// at the time of a freshness statement of the voters; the old value stays active while a change waits; each owner
// cancels alone, an admin can not; a new secret at the same location does not wait; break-glass applies at once;
// new recipients wait for the remote uploads (44-A).
func TestBackupWaiting(t *testing.T) {
	const hour = int64(3600_000)
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	bob := n.addUser("bob", "owner")
	carol := n.addUser("carol", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	approve := raftv1.Approval_DECISION_APPROVE
	apply := func(list ...any) {
		t.Helper()
		data, id := n.propose(n.owner, ops(list...), v2{stepUp: true})
		mustApply(t, n.apply(data))
		mustApply(t, n.apply(n.decide(bob, id, approve, true, n.now)))
		if n.state(id) != "applied" {
			t.Fatalf("change set %s: %s", id, n.state(id))
		}
	}
	s3 := n.s3Target("s3")
	apply(&raftv1.SetBackupTarget{Target: s3})
	if s := n.targetState(s3.Id); s != "pending" {
		t.Fatalf("a new target: %q", s)
	}
	// Before the end (72 hours): it still waits; after it: active.
	mustApply(t, n.apply(n.backupStep(n.now+71*hour)))
	if s := n.targetState(s3.Id); s != "pending" {
		t.Fatalf("after 71 hours: %q", s)
	}
	mustApply(t, n.apply(n.backupStep(n.now+73*hour)))
	wantReject(t, n.apply(n.backupStep(n.now+73*hour)), "not newer")
	if s := n.targetState(s3.Id); s != "active" {
		t.Fatalf("after 73 hours: %q", s)
	}
	// A new secret (and access key) at the same location: no waiting time (question 372).
	sec := n.s3Target("s3")
	sec.Id, sec.AccessKey, sec.SealedSecret = s3.Id, "AKIANEW", bytes.Repeat([]byte{3}, 48)
	apply(&raftv1.SetBackupTarget{Target: sec})
	if s := n.targetState(s3.Id); s != "active" {
		t.Fatalf("a new secret: %q", s)
	}
	// A new location waits; the old value stays active.
	moved := n.s3Target("s3")
	moved.Id, moved.Endpoint = s3.Id, "https://evil.example.net"
	apply(&raftv1.SetBackupTarget{Target: moved})
	rows, err := BackupTargets(t.Context(), n.db, n.netID())
	if err != nil || len(rows) != 1 || rows[0].Target.GetEndpoint() != s3.Endpoint || n.targetState(s3.Id) != "active+pending" {
		t.Fatalf("the old value while the change waits: %v %v %q", rows, err, n.targetState(s3.Id))
	}
	// An admin can not cancel it; each owner cancels it alone (medium: no second owner).
	wantReject(t, n.apply(n.changeSetV2(carol, ops(&raftv1.CancelBackupTarget{Id: s3.Id}), v2{stepUp: true, effects: make([]byte, 32)})), "role owner")
	mustApply(t, n.apply(n.changeSetV2(bob, ops(&raftv1.CancelBackupTarget{Id: s3.Id}), v2{stepUp: true})))
	if s := n.targetState(s3.Id); s != "active" {
		t.Fatalf("after the cancel: %q", s)
	}
	wantReject(t, n.apply(n.changeSetV2(bob, ops(&raftv1.CancelBackupTarget{Id: s3.Id}), v2{stepUp: true, effects: make([]byte, 32)})),
		"no change")

	// Break-glass (44-C): a root approval applies a new target at once.
	urgent := n.s3Target("urgent")
	data, id := n.propose(n.owner, ops(&raftv1.SetBackupTarget{Target: urgent}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decideRoot(n.owner, id, n.f.root, nil)))
	if s := n.targetState(urgent.Id); s != "active" {
		t.Fatalf("break-glass: %q", s)
	}

	// New recipients (44-A): they apply at once, the uploads to the remote targets wait; a cancel restores the
	// recipients of before.
	r1, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	r2, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	data, id = n.propose(n.owner, ops(&raftv1.SetBackupRecipients{Recipients: []string{r1.Recipient().String()}}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decideRoot(n.owner, id, n.f.root, nil)))
	if w, _ := RecipientsWaiting(t.Context(), n.db, n.netID()); w {
		t.Fatal("break-glass recipients wait")
	}
	apply(&raftv1.SetBackupRecipients{Recipients: []string{r2.Recipient().String()}})
	got, _ := BackupRecipients(t.Context(), n.db)
	if w, _ := RecipientsWaiting(t.Context(), n.db, n.netID()); !w || len(got) != 1 || got[0] != r2.Recipient().String() {
		t.Fatalf("new recipients: waiting %v, %v", w, got)
	}
	// S-149: the cancel of the recipients changes the active recipients: one owner alone is refused, two owners apply it.
	wantReject(t, n.apply(n.changeSetV2(bob, ops(&raftv1.CancelBackupTarget{Id: BackupRecipientsID}), v2{stepUp: true})),
		"second owner")
	apply(&raftv1.CancelBackupTarget{Id: BackupRecipientsID})
	got, _ = BackupRecipients(t.Context(), n.db)
	if w, _ := RecipientsWaiting(t.Context(), n.db, n.netID()); w || len(got) != 1 || got[0] != r1.Recipient().String() {
		t.Fatalf("after the cancel of the recipients: waiting %v, %v", w, got)
	}
}

// TestBackupPolicy (plan 44 §3.4): the ranges; a shorter waiting time has the approver role owner.
func TestBackupPolicy(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "owner")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	const h = int64(3600_000)
	for _, c := range []struct {
		p    *raftv1.SetBackupPolicy
		want string
	}{
		{&raftv1.SetBackupPolicy{IntervalMs: h / 2, MaxAgeMs: 2 * h, WaitingMs: 72 * h}, "interval"},
		{&raftv1.SetBackupPolicy{IntervalMs: 8 * 24 * h, MaxAgeMs: 9 * 24 * h, WaitingMs: 72 * h}, "interval"},
		{&raftv1.SetBackupPolicy{IntervalMs: 24 * h, MaxAgeMs: 24 * h, WaitingMs: 72 * h}, "maximum age"},
		{&raftv1.SetBackupPolicy{IntervalMs: 24 * h, MaxAgeMs: 48 * h, WaitingMs: 23 * h}, "waiting time"},
		{&raftv1.SetBackupPolicy{IntervalMs: 24 * h, MaxAgeMs: 48 * h, WaitingMs: 31 * 24 * h}, "waiting time"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.p), nil)), c.want)
	}
	longer := &raftv1.SetBackupPolicy{Enabled: true, IntervalMs: 12 * h, MaxAgeMs: 25 * h, WaitingMs: 96 * h}
	shorter := &raftv1.SetBackupPolicy{Enabled: true, IntervalMs: 12 * h, MaxAgeMs: 25 * h, WaitingMs: 24 * h}
	for _, c := range []struct {
		p    *raftv1.SetBackupPolicy
		want bool
	}{{longer, false}, {shorter, true}} {
		rv, err := Preview(t.Context(), n.db, n.owner.user, ops(c.p), n.now)
		if err != nil || rv.SecondOwner != c.want || rv.Risk != RiskHigh {
			t.Fatalf("preview of waiting %d: %+v %v", c.p.WaitingMs, rv, err)
		}
	}
	data, id := n.propose(n.owner, ops(longer), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(bob, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	p, err := LoadBackupPolicy(t.Context(), n.db, n.netID())
	if err != nil || !p.Enabled || p.IntervalMs != 12*h || p.MaxAgeMs != 25*h || p.WaitMs != 96*h {
		t.Fatalf("policy %+v %v", p, err)
	}
}

// netID is the ID of the network of the test.
func (n *adminNet) netID() string {
	n.t.Helper()
	var id string
	if err := n.db.QueryRow(`SELECT id FROM networks`).Scan(&id); err != nil {
		n.t.Fatal(err)
	}
	return id
}

// recordBackup is a RECORD_BACKUP of the node at the time of the test.
func (n *adminNet) recordBackup(p *raftv1.RecordBackup) []byte {
	if p.TimeMs == 0 {
		p.TimeMs = n.now
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_BACKUP, p)
}

// events returns the number of the webhook events of the kind.
func (n *adminNet) events(kind string) int {
	var c int
	_ = n.db.QueryRow(`SELECT count(*) FROM webhook_events WHERE kind = ?`, kind).Scan(&c)
	return c
}

// TestRecordBackup (plan 44 §3.5, §3.9): the records of an active voter for an applied target; the newest good
// upload and the last 50 records stay; the event backup.failed after a good upload, then at most each 24 hours; the
// check of a second node gives alert.backup_missing; RECORD_ALERT alert.backup_stale names the target.
func TestRecordBackup(t *testing.T) {
	const hour = int64(3600_000)
	n := newAdminNet(t)
	n.enableAll()
	if _, err := n.db.Exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`); err != nil {
		t.Fatal(err)
	}
	spool := &raftv1.BackupTarget{Id: newID(t, ids.BackupTarget, n.f.now), Name: "spool", Kind: TargetSpool}
	s3 := n.s3Target("s3")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupTarget{Target: spool}, &raftv1.SetBackupTarget{Target: s3}), nil)))
	// ok is a good upload of the entries up to idx; the object name has the revision and the index (S-147).
	ok := func(id, prefix string, idx uint64) *raftv1.RecordBackup {
		return &raftv1.RecordBackup{TargetId: id, Kind: RecordUpload, Result: "ok", Revision: 3, LastIndex: idx,
			CheckpointIndex: 1, Object: fmt.Sprintf("%shome-20261205T020000Z-r3-i%d.mgbackup", prefix, idx), Size: 1234,
			Sha256: make([]byte, 32)}
	}
	failed := func(id, reason string) *raftv1.RecordBackup {
		return &raftv1.RecordBackup{TargetId: id, Kind: RecordUpload, Result: "failed", Reason: reason}
	}
	// Refused: a target that waits, an unknown one, a check of the spool, an unknown reason, a good record without
	// an object, a text in the object name.
	wantReject(t, n.apply(n.recordBackup(ok(s3.Id, "", 2))), "no applied target")
	wantReject(t, n.apply(n.recordBackup(ok("bkt_x", "", 2))), "no applied target")
	wantReject(t, n.apply(n.recordBackup(&raftv1.RecordBackup{TargetId: spool.Id, Kind: RecordCheck, Result: "ok",
		Object: "x.mgbackup"})), "spool")
	wantReject(t, n.apply(n.recordBackup(failed(spool.Id, "the server said: no"))), "reason")
	empty := ok(spool.Id, "", 2)
	empty.Object = ""
	wantReject(t, n.apply(n.recordBackup(empty)), "without an object")
	wantReject(t, n.apply(n.recordBackup(ok(spool.Id, "a b?", 2))), "object name")
	// S-147: the object name has the revision and the index of the record; no "..".
	other := ok(spool.Id, "", 2)
	other.Object = "home-old-r1-i1.mgbackup"
	wantReject(t, n.apply(n.recordBackup(other)), "revision and the index")
	wantReject(t, n.apply(n.recordBackup(ok(spool.Id, "../", 2))), "object name")
	wantReject(t, n.apply(n.recordBackup(ok(spool.Id, "", 1<<40))), "after the entry")
	wantReject(t, n.apply(n.recordBackup(&raftv1.RecordBackup{TargetId: spool.Id, Kind: RecordUpload, Result: "ok",
		Object: "x.mgbackup", TimeMs: n.now + 10*hour})), "tolerance")

	// The first failure gives backup.failed, the next ones in 24 hours do not; after a good upload, again.
	mustApply(t, n.apply(n.recordBackup(failed(spool.Id, "refused"))))
	mustApply(t, n.apply(n.recordBackup(failed(spool.Id, "refused"))))
	if c := n.events(EventBackupFailed); c != 1 {
		t.Fatalf("backup.failed after two failures: %d", c)
	}
	n.now += 25 * hour
	mustApply(t, n.apply(n.recordBackup(failed(spool.Id, "refused"))))
	mustApply(t, n.apply(n.recordBackup(ok(spool.Id, "", 2))))
	mustApply(t, n.apply(n.recordBackup(failed(spool.Id, "server"))))
	// S-147: the old object again (an index that is not higher than the newest good upload) is refused.
	wantReject(t, n.apply(n.recordBackup(ok(spool.Id, "", 2))), "not higher")
	if c := n.events(EventBackupFailed); c != 3 {
		t.Fatalf("backup.failed after 24 hours and after a good upload: %d", c)
	}
	// 55 more failures: the last 50 records and the newest good upload stay.
	for range 55 {
		mustApply(t, n.apply(n.recordBackup(failed(spool.Id, "connect"))))
	}
	recs, err := BackupRecords(t.Context(), n.db, n.netID(), spool.Id)
	good, has, err2 := LastGoodBackup(t.Context(), n.db, n.netID(), spool.Id)
	if err != nil || err2 != nil || len(recs) != 51 || !has || good.Object != "home-20261205T020000Z-r3-i2.mgbackup" || good.NodeID != n.nodeID() {
		t.Fatalf("the records: %d, the good one %+v %v, %v %v", len(recs), good, has, err, err2)
	}

	// The check of a second node: missing gives alert.backup_missing.
	mustApply(t, n.apply(n.backupStep(n.now+(73-25)*hour+25*hour)))
	mustApply(t, n.apply(n.recordBackup(ok(s3.Id, "magrathea/", 3))))
	mustApply(t, n.apply(n.recordBackup(&raftv1.RecordBackup{TargetId: s3.Id, Kind: RecordCheck, Result: "failed",
		Reason: ReasonMissing, Object: "magrathea/home-20261205T020000Z-r3-i3.mgbackup"})))
	if c := n.events(EventBackupMissing); c != 1 {
		t.Fatalf("alert.backup_missing: %d", c)
	}
	// The stale alert of a node names the target.
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: EventBackupStale, TimeMs: n.now, ObjectId: s3.Id})))
	var objects string
	if err := n.db.QueryRow(`SELECT objects FROM webhook_events WHERE kind = ?`, EventBackupStale).Scan(&objects); err != nil ||
		!strings.Contains(objects, `"type":"backup_target"`) {
		t.Fatalf("alert.backup_stale: %q %v", objects, err)
	}
	// REQUEST_BACKUP (admin backup run): only for an active owner.
	admin := n.addUser("carol", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: admin.user, State: "active"}), nil)))
	req := func(user string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_REQUEST_BACKUP,
			&raftv1.RequestBackup{TimeMs: n.now, UserId: user})
	}
	wantReject(t, n.apply(req(admin.user)), "not an active owner")
	mustApply(t, n.apply(req(n.owner.user)))
	if ms, err := BackupRunMs(t.Context(), n.db, n.netID()); err != nil || ms != n.now {
		t.Fatalf("the request: %d %v", ms, err)
	}
	// S-150: at most one request in 10 minutes.
	wantReject(t, n.apply(req(n.owner.user)), "10 minutes")
	// The removal of a target removes its records.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveBackupTarget{Id: spool.Id}), nil)))
	if recs, _ := BackupRecords(t.Context(), n.db, n.netID(), spool.Id); len(recs) != 0 {
		t.Fatalf("records after the removal: %d", len(recs))
	}
}

// TestBackupBeforeGate (S-151, SR-2026-12-05b): before the gates, the commands of release 0.36 give the result of
// 0.36: RECORD_ALERT names an object bkt_… as a device, and RotateCredentialKey ignores backup_secrets (a node of 0.36
// does not know the field).
func TestBackupBeforeGate(t *testing.T) {
	n := newAdminNet(t)
	var old []string // the features of release 0.36
	for _, f := range Features() {
		if !slices.Contains([]string{featureBackupEvents, featureOwnerApproval, "op/84", "op/85", "op/86", "op/87", "cmd/55/1",
			"cmd/56/1", "cmd/57/1"}, f) {
			old = append(old, f)
		}
	}
	node := n.nodeID()
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.36.0",
		Features: old})))
	if _, err := n.db.Exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: EventConfigRollback, TimeMs: n.now, ObjectId: "bkt_x"})))
	var objects string
	if err := n.db.QueryRow(`SELECT objects FROM webhook_events`).Scan(&objects); err != nil ||
		!strings.Contains(objects, `"type":"device","id":"bkt_x"`) {
		t.Fatalf("before the gate: %q %v", objects, err)
	}
	tx, err := n.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := resealBackupSecrets(t.Context(), &apply{tx: tx}, n.netID(), []*raftv1.SealedBackupSecret{{TargetId: "bkt_x",
		Data: bytes.Repeat([]byte{1}, 48)}}); err != nil {
		t.Fatalf("backup_secrets before the gate: %v", err)
	}
}

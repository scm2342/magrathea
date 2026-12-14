package server

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agekey"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/egress"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"google.golang.org/protobuf/proto"
)

// putTarget writes an applied target into the state (the waiting time is a test of the state machine).
func (e *env) putTarget(t *raftv1.BackupTarget) {
	e.t.Helper()
	c := proto.Clone(t).(*raftv1.BackupTarget)
	c.SealedSecret = nil
	cfg, _ := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if _, err := e.state.Exec(`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`, t.Id, e.net.NetworkID, t.Name, t.Kind, cfg, t.SealedSecret,
		time.Now().UnixMilli()); err != nil {
		e.t.Fatal(err)
	}
}

// storage is an S3 and WebDAV test server: it keeps the objects of each PUT; fail gives the status of the next ones.
type storage struct {
	*httptest.Server
	mu      sync.Mutex
	objects map[string][]byte
	fail    int
}

func newStorage(t *testing.T) *storage {
	st := &storage{objects: map[string][]byte{}}
	st.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.fail != 0 {
			w.WriteHeader(st.fail)
			return
		}
		switch r.Method {
		case http.MethodPut:
			if _, ok := st.objects[r.URL.Path]; ok && r.Header.Get("If-None-Match") == "*" {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			b, _ := io.ReadAll(r.Body)
			st.objects[r.URL.Path] = b
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			b, ok := st.objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		}
	}))
	t.Cleanup(st.Close)
	return st
}

func newTestID(t *testing.T, prefix string, at time.Time) string {
	t.Helper()
	id, err := ids.New(prefix, at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestBackupScheduler (plan 44 §3.5): the leader makes one file and sends it to each target that is due (the spool,
// S3, WebDAV); the records, the audit events and the backoff; no target is due before the interval, admin backup run
// makes one now; a node without the credential key sends only to the spool (44-B); new recipients stop the remote
// uploads (44-A); a failure gives a fixed reason. The check of a second node finds a missing object (§3.9).
func TestBackupScheduler(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	id, _ := age.GenerateHybridIdentity()
	for _, o := range []*raftv1.Operation{op(&raftv1.SetBackupRecipients{Recipients: []string{id.Recipient().String()}}),
		op(&raftv1.SetBackupPolicy{Enabled: true, IntervalMs: 3600_000, MaxAgeMs: 7200_000, WaitingMs: 86400_000})} {
		if res := e.changeSet(owner, o); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	// The recipients of before wait for the remote uploads (44-A): this test ends the waiting time in the state.
	if _, err := e.state.Exec(`DELETE FROM pending_activations`); err != nil {
		t.Fatal(err)
	}
	// The backup of this node: a checkpoint with the attestation of the voter (the check of the file needs it).
	chain, err := e.srv.currentChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fp := manifest.Fingerprint(chain.Signed(0)[0])
	hash := [32]byte{9}
	at, err := attest.Sign(e.srv.signer, fp, e.net.NodeID, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	e.srv.SetBackup(func(context.Context) (*backupv1.Backup, error) {
		made++
		return &backupv1.Backup{Version: 1, NetworkFingerprint: fp, NodeId: e.net.NodeID, CreatedMs: time.Now().UnixMilli(),
			CheckpointIndex: 1, StateHash: hash[:], LastIndex: 1 + uint64(made), Snapshot: []byte("snap"),
			Attestations: []*signv1.Signed{at}}, nil
	})
	spoolDir := t.TempDir()
	e.srv.cfg.BackupSpool = spoolDir
	store := newStorage(t)
	roots := x509.NewCertPool()
	roots.AddCert(store.Certificate())
	e.srv.SetBackupTestClient(egress.Options{Roots: roots, Timeout: 10 * time.Second, AllowLoopback: true})
	seal := func(id, s string) []byte {
		b, err := credential.SealFor(pub, credential.PurposeBackupTarget, id, []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	now := time.Now()
	spool := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, now), Name: "spool", Kind: fsm.TargetSpool}
	s3 := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, now), Name: "s3", Kind: fsm.TargetS3, Endpoint: store.URL,
		Region: "eu-central-1", Bucket: "backups", Prefix: "mg/", AccessKey: "AKIA"}
	s3.SealedSecret = seal(s3.Id, "s3 secret")
	dav := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, now), Name: "dav", Kind: fsm.TargetWebDAV,
		Endpoint: store.URL + "/dav/", AccessKey: "mg"}
	dav.SealedSecret = seal(dav.Id, "dav password")
	// S-146: a value sealed for another purpose (a credential record) is not a secret of a target: nothing is sent.
	record, err := credential.Seal(pub, &raftv1.CredentialSecret{Version: 1, UserId: "usr_x", CredentialId: "crd_x",
		Secret: &raftv1.CredentialSecret_TotpSeed{TotpSeed: []byte("THE TOTP SEED")}})
	if err != nil {
		t.Fatal(err)
	}
	oracle := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, now), Name: "oracle", Kind: fsm.TargetWebDAV,
		Endpoint: store.URL + "/oracle/", AccessKey: "mg", SealedSecret: record}
	for _, tg := range []*raftv1.BackupTarget{spool, s3, dav, oracle} {
		e.putTarget(tg)
	}
	round := func() {
		t.Helper()
		pol, err := fsm.LoadBackupPolicy(ctx, e.state, e.net.NetworkID)
		if err != nil {
			t.Fatal(err)
		}
		targets, err := fsm.BackupTargets(ctx, e.state, e.net.NetworkID)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.srv.backupRound(ctx, e.net.NetworkID, pol, targets); err != nil {
			t.Fatal(err)
		}
	}
	last := func(tg *raftv1.BackupTarget) []fsm.BackupRecord {
		t.Helper()
		recs, err := fsm.BackupRecords(ctx, e.state, e.net.NetworkID, tg.Id)
		if err != nil {
			t.Fatal(err)
		}
		return recs
	}
	round()
	if made != 1 {
		t.Fatalf("%d backups for three targets", made)
	}
	if r := last(oracle); len(r) != 1 || r[0].Reason != egress.ReasonCredentials {
		t.Fatalf("a credential record as the secret of a target: %+v", r)
	}
	if _, err := e.state.Exec(`DELETE FROM backup_targets WHERE id = ?`, oracle.Id); err != nil {
		t.Fatal(err)
	}
	for _, tg := range []*raftv1.BackupTarget{spool, s3, dav} {
		if r := last(tg); len(r) != 1 || r[0].Result != "ok" || r[0].Object == "" || r[0].Size == 0 {
			t.Fatalf("the record of %s: %+v", tg.Name, r)
		}
	}
	files, _ := os.ReadDir(spoolDir)
	if len(files) != 1 || !strings.HasPrefix(files[0].Name(), "home-") || !strings.HasSuffix(files[0].Name(), ".mgbackup") {
		t.Fatalf("the spool: %v", files)
	}
	store.mu.Lock()
	n := len(store.objects)
	var s3Key string
	for k := range store.objects {
		if strings.HasPrefix(k, "/backups/mg/home-") {
			s3Key = k
		}
	}
	store.mu.Unlock()
	if n != 2 || s3Key == "" {
		t.Fatalf("the objects: %d, S3 %q", n, s3Key)
	}
	var audits int
	if err := e.local.QueryRow(`SELECT count(*) FROM local_audit_events WHERE instr(payload, ?) > 0`, []byte(auditBackupUp)).Scan(&audits); err != nil || audits != 3 {
		t.Errorf("audit events: %d %v", audits, err)
	}

	// Before the interval: nothing is due; admin backup run: now.
	round()
	if made != 1 {
		t.Fatalf("a backup before the interval: %d", made)
	}
	e.srv.RunBackupNow()
	round()
	if made != 2 || len(last(s3)) != 2 {
		t.Fatalf("admin backup run: %d backups, %d records", made, len(last(s3)))
	}

	// REQUEST_BACKUP of an owner (admin backup run on another node): the leader sends to each target.
	var ownerUser string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&ownerUser); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetUserState{UserId: ownerUser, State: "active"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	time.Sleep(5 * time.Millisecond) // the request is after the newest record
	if err := e.srv.RequestBackup(ctx, ownerUser); err != nil {
		t.Fatal(err)
	}
	round()
	if made != 3 || len(last(dav)) != 3 {
		t.Fatalf("REQUEST_BACKUP: %d backups, %d records", made, len(last(dav)))
	}
	round()
	if made != 3 {
		t.Fatalf("a second backup for one request: %d", made)
	}
	// A failure: the fixed reason, then the backoff (no retry before it).
	store.mu.Lock()
	store.fail = http.StatusServiceUnavailable
	store.mu.Unlock()
	e.srv.RunBackupNow()
	round()
	if r := last(s3)[0]; r.Result != "failed" || r.Reason != egress.ReasonServer || r.Object != "" {
		t.Fatalf("a failure: %+v", r)
	}
	store.mu.Lock()
	store.fail = 0
	store.mu.Unlock()
	if _, err := e.state.Exec(`DELETE FROM backup_records WHERE kind = 'upload' AND result = 'ok' AND target_id = ?`, s3.Id); err != nil {
		t.Fatal(err)
	}
	round()
	if r := last(s3); r[0].Result != "failed" {
		t.Fatalf("a retry before the backoff: %+v", r[0])
	}

	// A node without the credential key: only the spool; the remote targets record credentials (44-B).
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = nil, nil
	e.srv.credMu.Unlock()
	e.srv.backups.mu.Lock()
	clear(e.srv.backups.next)
	e.srv.backups.mu.Unlock()
	e.srv.RunBackupNow()
	round()
	if r := last(dav)[0]; r.Result != "failed" || r.Reason != egress.ReasonCredentials {
		t.Fatalf("without the credential key: %+v", r)
	}
	if r := last(spool)[0]; r.Result != "ok" {
		t.Fatalf("the spool without the credential key: %+v", r)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()

	// New recipients wait: no remote upload, the spool continues (44-A).
	if res := e.changeSet(owner, op(&raftv1.SetBackupRecipients{Recipients: []string{id.Recipient().String()}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	before := len(last(dav))
	e.srv.RunBackupNow()
	round()
	if len(last(dav)) != before {
		t.Fatalf("a remote upload while new recipients wait")
	}

	// The status (plan 44 §3.10): no secret; the waiting recipients; the warning of WebDAV and of one owner.
	status, err := BackupStatus(ctx, e.state, e.net.NetworkID)
	if err != nil || len(status.GetTargets()) != 3 || status.GetRecipientsPendingUntilMs() == 0 ||
		!slices.Contains(status.GetWarnings(), warnOneOwner) {
		t.Fatalf("the status: %+v %v", status, err)
	}
	// Question 457: post-quantum recipients have no warning; the X25519 recipients of a network from before have one.
	pqWarning := agekey.ClassicWarning([]string{"age1x"})
	if slices.Contains(status.GetWarnings(), pqWarning) {
		t.Errorf("a warning for post-quantum recipients: %v", status.GetWarnings())
	}
	classic, _ := age.GenerateX25519Identity() //nolint:staticcheck // the recipients of a network from before
	if _, err := e.state.Exec(`UPDATE networks SET backup_recipients = ?`, classic.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	if st, err := BackupStatus(ctx, e.state, e.net.NetworkID); err != nil || !slices.Contains(st.GetWarnings(), pqWarning) {
		t.Errorf("no warning for X25519 recipients: %v %v", st.GetWarnings(), err)
	}
	// S-320 (SR-2026-12-14): without the gate check/pq-backup (an older server node) the network accepts only X25519
	// recipients: no warning.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = 'check/pq-backup'`); err != nil {
		t.Fatal(err)
	}
	if st, err := BackupStatus(ctx, e.state, e.net.NetworkID); err != nil || slices.Contains(st.GetWarnings(), pqWarning) {
		t.Errorf("a warning without the gate: %v %v", st.GetWarnings(), err)
	}
	if _, err := e.state.Exec(`INSERT INTO enabled_features VALUES ('check/pq-backup')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET backup_recipients = ?`, strings.Join(status.GetRecipients(), "\n")); err != nil {
		t.Fatal(err)
	}
	for _, ts := range status.GetTargets() {
		if len(ts.GetTarget().GetSealedSecret()) > 0 || (ts.GetTarget().GetKind() == fsm.TargetWebDAV &&
			!slices.Contains(ts.GetWarnings(), warnWebDAV)) || (ts.GetTarget().GetKind() != fsm.TargetSpool && !ts.GetHasSecret()) {
			t.Fatalf("the status of a target: %+v", ts)
		}
	}
	// The check of a second node: the newest good upload of another node; this node is the checker; the object is
	// missing.
	if _, err := e.state.Exec(`UPDATE nodes SET credentials = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`INSERT INTO backup_records (network_id, target_id, seq, kind, result, revision, last_index,
		checkpoint_index, time_ms, node_id, object, size) VALUES (?, ?, 1, 'upload', 'ok', 1, 1, 1, ?, 'nod_other',
		'mg/home-gone.mgbackup', 10)`, e.net.NetworkID, s3.Id, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	pol, _ := fsm.LoadBackupPolicy(ctx, e.state, e.net.NetworkID)
	targets, _ := fsm.BackupTargets(ctx, e.state, e.net.NetworkID)
	if err := e.srv.backupCheck(ctx, e.net.NetworkID, pol, targets, time.Now()); err != nil {
		t.Fatal(err)
	}
	var check *fsm.BackupRecord
	for _, r := range last(s3) {
		if r.Kind == fsm.RecordCheck {
			check = &r
			break
		}
	}
	if check == nil || check.Result != "failed" || check.Reason != fsm.ReasonMissing || check.Object != "mg/home-gone.mgbackup" {
		t.Fatalf("the check: %+v", check)
	}
	// S-152 (SR-2026-12-05b): the missing backup is also an audit event of the checker (not only a webhook event).
	if err := e.local.QueryRow(`SELECT count(*) FROM local_audit_events WHERE instr(payload, ?) > 0`,
		[]byte("backup.check_failed")).Scan(&audits); err != nil || audits != 1 {
		t.Errorf("the audit event of the check: %d %v", audits, err)
	}
}

// TestBackupStaleAlert (plan 44 §3.5): each node alerts when the newest good backup of a target is older than the
// maximum age (a target without one: since it was set); a recent one gives no alert.
func TestBackupStaleAlert(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetBackupPolicy{Enabled: true, IntervalMs: 3600_000, MaxAgeMs: 7200_000,
		WaitingMs: 86400_000})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	old := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, time.Now()), Name: "old", Kind: fsm.TargetSpool}
	fresh := &raftv1.BackupTarget{Id: newTestID(t, ids.BackupTarget, time.Now()), Name: "fresh", Kind: fsm.TargetSpool}
	e.putTarget(old)
	e.putTarget(fresh)
	if _, err := e.state.Exec(`UPDATE backup_targets SET set_ms = ? WHERE id = ?`, time.Now().Add(-3*time.Hour).UnixMilli(),
		old.Id); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.BackupAutoStep(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.srv.webhook.mu.Lock()
	_, stale := e.srv.webhook.alerts[fsm.EventBackupStale+"\x00"+old.Id]
	_, other := e.srv.webhook.alerts[fsm.EventBackupStale+"\x00"+fresh.Id]
	e.srv.webhook.mu.Unlock()
	if !stale || other {
		t.Fatalf("the stale alert: old %v, fresh %v", stale, other)
	}
}

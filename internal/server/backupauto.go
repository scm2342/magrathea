package server

// The automatic backups (release 0.37, plan 44, ADR-0074): the steps of the leader.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/backup"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/egress"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"google.golang.org/protobuf/proto"
)

// BackupStep submits BACKUP_STEP with a new freshness statement of the voters when a change waits whose waiting time
// ends before the statement (plan 44 §3.3). The leader calls it about each hour. It reports whether it submitted one.
func (s *Server) BackupStep(ctx context.Context) (bool, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/55/1"); err != nil || !on {
		return false, err
	}
	get := s.freshness.Load()
	if get == nil {
		return false, nil
	}
	stmt := (*get)()
	if stmt == nil {
		return false, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	at, err := freshness.Verify(stmt, manifest.Fingerprint(chain.Signed(0)[0]), chain.Current())
	if err != nil {
		return false, nil
	}
	var due int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM pending_activations p JOIN networks n
		ON n.id = p.network_id WHERE p.until_ms <= ? AND n.backup_step_ms < ?`, at.UnixMilli(), at.UnixMilli()).Scan(&due); err != nil {
		return false, err
	}
	if due == 0 {
		return false, nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_BACKUP_STEP,
		&raftv1.BackupStep{Freshness: stmt})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	if res.Rejected() {
		return false, fmt.Errorf("the step of the backup targets: %s", res.Reason)
	}
	return true, nil
}

// The technical defaults of plan 44 §3.5, §3.6 and the review of 2026-12-05.
const (
	backupEvery       = time.Minute
	backupMaxFile     = 1 << 30 // the largest file (one PUT): the reason size
	backupUploadLimit = 30 * time.Minute
	backupBackoffMin  = time.Minute
	backupBackoffMax  = time.Hour
	auditBackupUp     = "backup.uploaded"
	auditBackupFailed = "backup.upload_failed"
	auditBackupCheck  = "backup.check_failed" // S-152
)

// backupState is the state of the automatic backups of this node (not replicated): the backoff of each target, the
// time of the last round and of the last check of a second node.
type backupState struct {
	mu       sync.Mutex
	last     time.Time            // the last round
	next     map[string]time.Time // the backoff after a failure, by target
	fails    map[string]int
	checked  map[string]time.Time // the last check of a second node, by target
	running  atomic.Bool          // a backup of the leader runs
	runNow   atomic.Bool          // admin backup run
	testOpts *egress.Options      // tests: the client options of the targets (the CA of the test server, loopback)
}

// SetBackupTestClient sets the client options of the targets (tests only).
func (s *Server) SetBackupTestClient(o egress.Options) {
	s.backups.mu.Lock()
	s.backups.testOpts = &o
	s.backups.mu.Unlock()
}

// RunBackupNow asks this node for an automatic backup at the next round of the leader (admin backup run).
func (s *Server) RunBackupNow() { s.backups.runNow.Store(true) }

// BackupAutoStep is one step of the automatic backups (servernode calls it often; it acts once a minute): on each node
// the stale alert and the check of a second node; on the leader the backups to the targets that are due (plan 44
// §3.5). The upload runs in the background.
func (s *Server) BackupAutoStep(ctx context.Context, leader bool) error {
	now := s.cfg.Now()
	st := &s.backups
	st.mu.Lock()
	if now.Sub(st.last) < backupEvery && !st.runNow.Load() && !st.requested(ctx, s.cfg.State) {
		st.mu.Unlock()
		return nil
	}
	st.last = now
	st.mu.Unlock()
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/56/1"); err != nil || !on {
		return err
	}
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	pol, err := fsm.LoadBackupPolicy(ctx, s.cfg.State, n.id)
	if err != nil || !pol.Enabled {
		return err
	}
	targets, err := fsm.BackupTargets(ctx, s.cfg.State, n.id)
	if err != nil || len(targets) == 0 {
		return err
	}
	if err := s.backupStale(ctx, n.id, pol, targets, now); err != nil {
		return err
	}
	if !leader {
		return s.backupCheck(ctx, n.id, pol, targets, now)
	}
	if !st.running.CompareAndSwap(false, true) {
		return nil
	}
	go func() {
		defer st.running.Store(false)
		bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*backupUploadLimit)
		defer cancel()
		if err := s.backupRound(bctx, n.id, pol, targets); err != nil {
			s.log.Warn("automatic backup", "error", err)
		}
	}()
	return nil
}

// backupStale is the alert of each node (plan 44 §3.5): the newest good backup of an active target is older than the
// maximum age (a target without one: since it was set). RecordAlert sends it at most once an hour.
func (s *Server) backupStale(ctx context.Context, networkID string, pol fsm.BackupPolicy, targets []fsm.BackupTargetRow,
	now time.Time) error {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "check/backup-events"); err != nil || !on {
		return err
	}
	for _, t := range targets {
		good, ok, err := fsm.LastGoodBackup(ctx, s.cfg.State, networkID, t.Target.GetId())
		if err != nil {
			return err
		}
		since := t.SetMs
		if ok {
			since = good.TimeMs
		}
		if now.UnixMilli()-since > pol.MaxAgeMs {
			s.RecordAlert(ctx, fsm.EventBackupStale, t.Target.GetId())
		}
	}
	return nil
}

// backupRound makes one backup and sends it to each target that is due (the interval since its newest good upload,
// the backoff after a failure; admin backup run). Remote targets wait while new recipients wait (44-A).
func (s *Server) backupRound(ctx context.Context, networkID string, pol fsm.BackupPolicy, targets []fsm.BackupTargetRow) error {
	st := &s.backups
	now := s.cfg.Now()
	runNow := st.runNow.Swap(false)
	requested, err := fsm.BackupRunMs(ctx, s.cfg.State, networkID) // admin backup run on any node (REQUEST_BACKUP)
	if err != nil {
		return err
	}
	recipients, err := fsm.BackupRecipients(ctx, s.cfg.State)
	if err != nil || len(recipients) == 0 {
		return err
	}
	waiting, err := fsm.RecipientsWaiting(ctx, s.cfg.State, networkID)
	if err != nil {
		return err
	}
	var due []*raftv1.BackupTarget
	for _, t := range targets {
		id := t.Target.GetId()
		if t.Target.GetKind() != fsm.TargetSpool && waiting {
			continue
		}
		attempt, err := fsm.LastBackupAttempt(ctx, s.cfg.State, networkID, id)
		if err != nil {
			return err
		}
		asked := runNow || requested > attempt
		st.mu.Lock()
		next := st.next[id]
		st.mu.Unlock()
		if now.Before(next) && !asked {
			continue
		}
		good, ok, err := fsm.LastGoodBackup(ctx, s.cfg.State, networkID, id)
		if err != nil {
			return err
		}
		if asked || !ok || now.UnixMilli()-good.TimeMs >= pol.IntervalMs {
			due = append(due, t.Target)
		}
	}
	if len(due) == 0 {
		return nil
	}
	rec := &raftv1.RecordBackup{Kind: fsm.RecordUpload}
	file, h, reason := s.backupFile(ctx, recipients)
	var name, network string
	if h != nil {
		rec.Revision, rec.LastIndex, rec.CheckpointIndex = h.GetRevision(), h.GetLastIndex(), h.GetCheckpointIndex()
		sum := sha256.Sum256(file)
		rec.Sha256, rec.Size = sum[:], uint64(len(file))
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT name FROM networks WHERE id = ?`, networkID).Scan(&network); err != nil {
			return err
		}
		name = egress.ObjectName(network, h.GetCreatedMs(), h.GetRevision(), h.GetLastIndex())
	}
	for _, t := range due {
		r := proto.Clone(rec).(*raftv1.RecordBackup)
		r.TargetId, r.TimeMs = t.GetId(), s.cfg.Now().UnixMilli()
		err := errors.New(reason)
		if reason == "" {
			var object string
			uctx, cancel := context.WithTimeout(ctx, backupUploadLimit)
			object, err = s.uploadTarget(uctx, t, name, network+"-", file)
			cancel()
			r.Object = object
		}
		r.TimeMs = s.cfg.Now().UnixMilli()
		s.backupResult(ctx, t, r, err)
	}
	return nil
}

// backupFile makes the backup file; reason is the fixed reason of a failure (empty: good). The attestations of a
// majority of the voters are checked before the upload (the review of 2026-12-05).
func (s *Server) backupFile(ctx context.Context, recipients []string) ([]byte, *backupv1.FileHeader, string) {
	f := s.backup.Load()
	if f == nil {
		return nil, nil, egress.ReasonServer
	}
	b, err := (*f)(ctx)
	if err != nil {
		s.log.Warn("automatic backup: the backup", "error", err)
		return nil, nil, egress.ReasonServer
	}
	file, h, err := s.sealBackup(ctx, b, recipients)
	if err != nil {
		s.log.Warn("automatic backup: the file", "error", err)
		return nil, nil, egress.ReasonServer
	}
	if len(file) > backupMaxFile {
		return nil, nil, egress.ReasonSize
	}
	if _, err := backup.VerifyFile(file, b.GetNetworkFingerprint()); err != nil {
		s.log.Warn("automatic backup: the check of the file", "error", err)
		return nil, nil, egress.ReasonAttestations
	}
	return file, h, ""
}

// uploadTarget sends the file to the target and returns the object name.
func (s *Server) uploadTarget(ctx context.Context, t *raftv1.BackupTarget, name, prefix string, file []byte) (string, error) {
	switch t.GetKind() {
	case fsm.TargetSpool:
		if s.cfg.BackupSpool == "" {
			return name, &egress.Error{Reason: egress.ReasonRefused, Err: errors.New("this node has no spool folder (-backup-spool)")}
		}
		return name, egress.WriteSpool(s.cfg.BackupSpool, name, prefix, file)
	}
	secret, err := s.targetSecret(t)
	if err != nil {
		return "", err
	}
	c, err := s.targetClient(t)
	if err != nil {
		return "", err
	}
	if t.GetKind() == fsm.TargetS3 {
		key := t.GetPrefix() + name
		return key, egress.S3{Endpoint: t.GetEndpoint(), Region: t.GetRegion(), Bucket: t.GetBucket(), AccessKey: t.GetAccessKey(),
			Secret: string(secret)}.Put(ctx, c, key, file, s.cfg.Now())
	}
	return name, egress.WebDAV{URL: t.GetEndpoint(), User: t.GetAccessKey(), Password: string(secret)}.Put(ctx, c, name, file)
}

// targetSecret opens the secret of a target with the credential key: a node without it gives the reason credentials
// (44-B: no lease to a credential node).
func (s *Server) targetSecret(t *raftv1.BackupTarget) ([]byte, error) {
	pub, priv := s.credentialKey()
	if pub == nil || priv == nil || len(t.GetSealedSecret()) == 0 {
		return nil, &egress.Error{Reason: egress.ReasonCredentials, Err: errors.New("no credential key or no secret on this node")}
	}
	// S-146: only a value sealed for this target opens (not a credential record or another secret).
	sec, err := credential.OpenFor(pub, priv, t.GetSealedSecret(), credential.PurposeBackupTarget, t.GetId())
	if err != nil {
		return nil, &egress.Error{Reason: egress.ReasonCredentials, Err: err}
	}
	return sec, nil
}

// targetClient is the client of a target: its CA certificate replaces the roots of the web PKI.
func (s *Server) targetClient(t *raftv1.BackupTarget) (*http.Client, error) {
	o := egress.Options{Timeout: backupUploadLimit}
	s.backups.mu.Lock()
	if s.backups.testOpts != nil {
		o = *s.backups.testOpts
	}
	s.backups.mu.Unlock()
	if pem := t.GetCaPem(); pem != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, &egress.Error{Reason: egress.ReasonTLS, Err: errors.New("the CA certificate of the target does not parse")}
		}
		o.Roots = pool
	}
	return egress.Client(o), nil
}

// backupResult records an upload (RECORD_BACKUP), the audit event, the metrics and the backoff.
func (s *Server) backupResult(ctx context.Context, t *raftv1.BackupTarget, r *raftv1.RecordBackup, err error) {
	st := &s.backups
	id := t.GetId()
	action := auditBackupUp
	r.Result = "ok"
	st.mu.Lock()
	if st.next == nil {
		st.next, st.fails = map[string]time.Time{}, map[string]int{}
	}
	if err != nil {
		r.Result, r.Reason, action = "failed", egress.Reason(err), auditBackupFailed
		if r.Reason == egress.ReasonServer && !errors.As(err, new(*egress.Error)) {
			r.Reason = err.Error() // a reason of backupFile
			if !slices.Contains(egress.Reasons, r.Reason) {
				r.Reason = egress.ReasonServer
			}
		}
		r.Object, r.Size, r.Sha256 = "", 0, nil
		st.fails[id]++
		st.next[id] = s.cfg.Now().Add(min(backupBackoffMax, backupBackoffMin<<min(st.fails[id]-1, 6)))
		s.log.Warn("automatic backup: the upload failed", "target", t.GetName(), "reason", r.Reason, "error", err)
	} else {
		delete(st.fails, id)
		delete(st.next, id)
	}
	st.mu.Unlock()
	if s.metrics != nil {
		s.metrics.backupUploads.WithLabelValues(t.GetName(), r.GetResult()).Inc()
		if err == nil {
			s.metrics.backupSize.WithLabelValues(t.GetName()).Set(float64(r.GetSize()))
		}
	}
	var node string
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&node)
	s.audit(ctx, "node:"+node, action, id, map[string]any{"object": r.GetObject(), "reason": r.GetReason(),
		"size": r.GetSize()})
	if err := s.recordBackup(ctx, r); err != nil {
		s.log.Warn("automatic backup: the record did not reach the state", "target", t.GetName(), "error", err)
	}
}

// recordBackup submits RECORD_BACKUP.
func (s *Server) recordBackup(ctx context.Context, r *raftv1.RecordBackup) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_BACKUP, r)
	if err != nil {
		return err
	}
	return s.apply(ctx, entry)
}

// backupCheck is the check of a second node (plan 44 §3.9): the active voter with the credential key and the lowest
// ID that did not make the newest good upload of a remote target checks once in each interval that the object exists
// with its size (HeadObject, HEAD). A missing object gives alert.backup_missing (the state machine).
func (s *Server) backupCheck(ctx context.Context, networkID string, pol fsm.BackupPolicy, targets []fsm.BackupTargetRow,
	now time.Time) error {
	st := &s.backups
	for _, t := range targets {
		tg := t.Target
		if tg.GetKind() == fsm.TargetSpool || tg.GetNoCheck() || t.State != "active" {
			continue
		}
		good, ok, err := fsm.LastGoodBackup(ctx, s.cfg.State, networkID, tg.GetId())
		if err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		var checker string
		err = s.cfg.State.QueryRowContext(ctx, `SELECT id FROM nodes WHERE network_id = ? AND state = 'active' AND role = 'voter'
			AND credentials = 1 AND id != ? ORDER BY id LIMIT 1`, networkID, good.NodeID).Scan(&checker)
		if errors.Is(err, sql.ErrNoRows) || checker != s.cfg.NodeID {
			continue
		}
		if err != nil {
			return err
		}
		st.mu.Lock()
		if st.checked == nil {
			st.checked = map[string]time.Time{}
		}
		last := st.checked[tg.GetId()]
		if now.Sub(last) < time.Duration(pol.IntervalMs)*time.Millisecond {
			st.mu.Unlock()
			continue
		}
		st.checked[tg.GetId()] = now
		st.mu.Unlock()
		r := &raftv1.RecordBackup{TargetId: tg.GetId(), Kind: fsm.RecordCheck, Result: "ok", Object: good.Object,
			Size: good.Size, Revision: good.Revision, LastIndex: good.LastIndex, CheckpointIndex: good.Checkpoint}
		size, err := s.headTarget(ctx, tg, good.Object)
		switch {
		case errors.Is(err, egress.ErrNotFound) || (err == nil && uint64(size) != good.Size):
			r.Result, r.Reason = "failed", fsm.ReasonMissing
		case err != nil:
			r.Result, r.Reason = "failed", egress.Reason(err)
		}
		r.TimeMs = s.cfg.Now().UnixMilli()
		if r.GetResult() != "ok" {
			// S-152 (SR-2026-12-05b): also without a webhook, the audit log and the metric show it.
			var node string
			_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&node)
			s.audit(ctx, "node:"+node, auditBackupCheck, tg.GetId(), map[string]any{"object": r.GetObject(),
				"reason": r.GetReason()})
			s.log.Warn("backup check: the newest backup of a target is not there", "target", tg.GetName(),
				"reason", r.GetReason())
		}
		if err := s.recordBackup(ctx, r); err != nil {
			s.log.Warn("backup check: the record did not reach the state", "target", tg.GetName(), "error", err)
		}
	}
	return nil
}

// headTarget returns the size of an object of a remote target.
func (s *Server) headTarget(ctx context.Context, t *raftv1.BackupTarget, object string) (int64, error) {
	secret, err := s.targetSecret(t)
	if err != nil {
		return 0, err
	}
	c, err := s.targetClient(t)
	if err != nil {
		return 0, err
	}
	hctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if t.GetKind() == fsm.TargetS3 {
		return egress.S3{Endpoint: t.GetEndpoint(), Region: t.GetRegion(), Bucket: t.GetBucket(), AccessKey: t.GetAccessKey(),
			Secret: string(secret)}.Head(hctx, c, object, s.cfg.Now())
	}
	return egress.WebDAV{URL: t.GetEndpoint(), User: t.GetAccessKey(), Password: string(secret)}.Head(hctx, c, object)
}

// requested reports whether a REQUEST_BACKUP is newer than the last round of this node (the leader acts at once).
func (st *backupState) requested(ctx context.Context, q *sql.DB) bool {
	var ms int64
	if q.QueryRowContext(ctx, `SELECT backup_run_ms FROM networks`).Scan(&ms) != nil {
		return false
	}
	return ms > st.last.UnixMilli()
}

// RequestBackup is admin backup run on this node: REQUEST_BACKUP for the leader (plan 44 §3.5).
func (s *Server) RequestBackup(ctx context.Context, userID string) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REQUEST_BACKUP,
		&raftv1.RequestBackup{TimeMs: s.cfg.Now().UnixMilli(), UserId: userID})
	if err != nil {
		return err
	}
	return s.apply(ctx, entry)
}

// backupCodeAlphabet are the characters of a challenge code (no 0, O, 1, I: the holder types it).
const backupCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// BackupKeyChallenges makes a challenge for each backup recipient whose attestation is due (plan 47 §7.4): a random code
// of 8 characters, encrypted to the recipient with age (armored), and its SHA-256 in BACKUP_KEY_CHALLENGE. The leader
// calls it about each hour.
func (s *Server) BackupKeyChallenges(ctx context.Context) error {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/60/1"); err != nil || !on {
		return err
	}
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	due, err := fsm.BackupKeysToChallenge(ctx, s.cfg.State, n.id, s.cfg.Now().UnixMilli())
	if err != nil {
		return err
	}
	for _, r := range due {
		code, err := randomCode(8)
		if err != nil {
			return err
		}
		ct, err := backup.EncryptText([]byte(code+"\n"), r)
		if err != nil {
			s.log.Warn("backup key challenge", "recipient", r, "error", err)
			continue
		}
		h := sha256.Sum256([]byte(code))
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_BACKUP_KEY_CHALLENGE,
			&raftv1.BackupKeyChallenge{Recipient: r, Ciphertext: ct, CodeHash: h[:]})
		if err != nil {
			return err
		}
		if res, err := s.raftApply(ctx, entry); err != nil {
			return err
		} else if res.Rejected() {
			s.log.Warn("backup key challenge refused", "recipient", r, "reason", res.Reason)
		}
	}
	return nil
}

// randomCode is a random code of n characters of backupCodeAlphabet.
func randomCode(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = backupCodeAlphabet[int(b[i])%len(backupCodeAlphabet)]
	}
	return string(b), nil
}

package fsm

// The automatic backups (release 0.37, plan 44, ADR-0074): the targets in the replicated state (§3.1), the waiting
// time of a new or changed remote target and of new recipients with the notice and the cancel (§3.3, 44-A), the
// policy (§3.4), and BACKUP_STEP (the end of the waiting times at the time of the voters). The approver role owner of
// these operations is in review.go (ownerOperation).

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// The kinds of the webhook events of the backups (plan 44 §3.8; the gate check/backup-events).
const (
	EventBackupTargetPending   = hookevent.BackupTargetPending
	EventBackupTargetActive    = hookevent.BackupTargetActive
	EventBackupTargetCancelled = hookevent.BackupTargetCancelled
	EventBackupDisabled        = hookevent.BackupDisabled
	EventBackupFailed          = hookevent.BackupFailed
	EventBackupStale           = hookevent.BackupStale
	EventBackupMissing         = hookevent.BackupMissing
)

// The technical defaults of plan 44 §9.
const (
	maxBackupTargets      = 4
	maxBackupTargetURL    = 512
	maxBackupTargetField  = 256
	maxBackupTargetCA     = 16 * 1024
	maxBackupTargetSecret = 1024
	minBackupInterval     = time.Hour
	maxBackupInterval     = 7 * 24 * time.Hour
	maxBackupMaxAge       = 30 * 24 * time.Hour
	minBackupWaiting      = 24 * time.Hour
	maxBackupWaiting      = 30 * 24 * time.Hour
	// BackupRecipientsID is the object ID of a change of the recipients that waits (CancelBackupTarget).
	BackupRecipientsID = "recipients"
)

// The kinds of the targets.
const (
	TargetSpool  = "spool"
	TargetS3     = "s3"
	TargetWebDAV = "webdav"
)

// The object types of pending_activations.
const (
	pendingTarget     = "backup_target"
	pendingRecipients = "backup_recipients"
)

var (
	backupTargetName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// backupPathChars are the characters of a bucket, a prefix and a path (§3.1): no %, no query.
	backupPathChars = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)
)

// backupTargetsGate reports whether the operations of the backup targets are enabled (op/84): before it, a change of
// the recipients does not wait (an old voter applies it at once).
func backupTargetsGate(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureOp(84))
}

// checkTargetURL checks the endpoint of an S3 target (collection false: https://host[:port], no path) or the URL of a
// WebDAV collection (collection true: a path that ends with /): HTTPS, a host, no user information, no query, no
// fragment, the characters of §3.1 in the path, and the address rule of the webhooks for a literal address (P-10).
// Plan 44 review of 2026-12-05: the rule of the webhook URL (only an origin, S-72) does not fit, thus a new check.
func checkTargetURL(raw string, collection bool) error {
	if len(raw) > maxBackupTargetURL {
		return reject("backup target URL: longer than %d bytes", maxBackupTargetURL)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || strings.Contains(raw, "#") {
		return reject("backup target URL %q: https://host[:port]/path, without user information, query and fragment", raw)
	}
	if !backupPathChars.MatchString(u.Path) || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
		return reject("backup target URL %q: the path has only the characters A-Za-z0-9._-/", raw)
	}
	switch {
	case collection && (u.Path == "" || !strings.HasSuffix(u.Path, "/")):
		return reject("backup target URL %q: the URL of the collection ends with /", raw)
	case !collection && u.Path != "" && u.Path != "/":
		return reject("backup target endpoint %q: https://host[:port] without a path (the bucket is a field)", raw)
	}
	if a, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && !WebhookAddrPermitted(a) {
		return reject("backup target URL: the address %s is loopback, link-local, unspecified or multicast", a)
	}
	return nil
}

// checkBackupTarget checks the fields of a target (§3.1).
func checkBackupTarget(t *raftv1.BackupTarget) error {
	if !ids.Valid(ids.BackupTarget, t.GetId()) {
		return reject("SetBackupTarget: the ID %q is not a backup target ID (%s_)", t.GetId(), ids.BackupTarget)
	}
	if !backupTargetName.MatchString(t.GetName()) {
		return reject("SetBackupTarget: the name %q: a-z, 0-9 and -, 1 to 32 characters", t.GetName())
	}
	if t.GetName() == BackupRecipientsID { // S-153: `target cancel recipients` cancels the recipients
		return reject("SetBackupTarget: the name %q is reserved", t.GetName())
	}
	for _, f := range []string{t.GetRegion(), t.GetBucket(), t.GetPrefix(), t.GetAccessKey()} {
		if len(f) > maxBackupTargetField {
			return reject("SetBackupTarget: a field is longer than %d bytes", maxBackupTargetField)
		}
	}
	if len(t.GetCaPem()) > maxBackupTargetCA {
		return reject("SetBackupTarget: the CA certificate is longer than %d bytes", maxBackupTargetCA)
	}
	switch t.GetKind() {
	case TargetSpool:
		// The spool target has no path in the state (§3.1): each node has its folder in the host configuration.
		if t.GetEndpoint()+t.GetRegion()+t.GetBucket()+t.GetPrefix()+t.GetAccessKey()+t.GetCaPem() != "" ||
			len(t.GetSealedSecret()) > 0 || t.GetObjectLock() || t.GetNoCheck() {
			return reject("SetBackupTarget: the spool target has only a name")
		}
		return nil
	case TargetS3:
		if err := checkTargetURL(t.GetEndpoint(), false); err != nil {
			return err
		}
		if t.GetBucket() == "" || strings.Contains(t.GetBucket(), "/") || !backupPathChars.MatchString(t.GetBucket()) {
			return reject("SetBackupTarget: the bucket %q: A-Za-z0-9._- (no /)", t.GetBucket())
		}
		if !backupPathChars.MatchString(t.GetPrefix()) || strings.HasPrefix(t.GetPrefix(), "/") ||
			strings.Contains(t.GetPrefix(), "..") || strings.Contains(t.GetPrefix(), "//") {
			return reject("SetBackupTarget: the prefix %q: A-Za-z0-9._-/, not from /", t.GetPrefix())
		}
		if t.GetRegion() == "" || !backupPathChars.MatchString(t.GetRegion()) || strings.Contains(t.GetRegion(), "/") {
			return reject("SetBackupTarget: the region %q", t.GetRegion())
		}
		if t.GetAccessKey() == "" || !printableASCII(t.GetAccessKey()) {
			return reject("SetBackupTarget: the access key ID")
		}
	case TargetWebDAV:
		if err := checkTargetURL(t.GetEndpoint(), true); err != nil {
			return err
		}
		if t.GetRegion()+t.GetBucket()+t.GetPrefix() != "" || t.GetObjectLock() {
			return reject("SetBackupTarget: a WebDAV target has the URL, the user, the CA and the secret")
		}
		if t.GetAccessKey() == "" || !printableASCII(t.GetAccessKey()) || strings.Contains(t.GetAccessKey(), ":") {
			return reject("SetBackupTarget: the user name")
		}
	default:
		return reject("SetBackupTarget: the kind %q (spool, s3 or webdav)", t.GetKind())
	}
	if n := len(t.GetSealedSecret()); n < 48 || n > maxBackupTargetSecret {
		return reject("SetBackupTarget: the sealed secret has %d bytes", n)
	}
	if t.GetCaPem() != "" && !strings.HasPrefix(strings.TrimSpace(t.GetCaPem()), "-----BEGIN CERTIFICATE-----") {
		return reject("SetBackupTarget: the CA certificate is not PEM")
	}
	return nil
}

// printableASCII reports whether s has only the characters 0x21 to 0x7e.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// targetConfig is the target without its secret (the column config).
func targetConfig(t *raftv1.BackupTarget) ([]byte, error) {
	c := proto.Clone(t).(*raftv1.BackupTarget)
	c.SealedSecret = nil
	return proto.MarshalOptions{Deterministic: true}.Marshal(c)
}

// sameLocation reports whether a and b send the backups to the same place with the same trust (question 372): all
// fields except the credentials (the access key ID or the user name, and the secret) and the check flag.
func sameLocation(a, b *raftv1.BackupTarget) bool {
	x, y := proto.Clone(a).(*raftv1.BackupTarget), proto.Clone(b).(*raftv1.BackupTarget)
	for _, t := range []*raftv1.BackupTarget{x, y} {
		t.SealedSecret, t.AccessKey, t.NoCheck = nil, "", false
	}
	return proto.Equal(x, y)
}

// BackupTargetRow is an applied target.
type BackupTargetRow struct {
	Target *raftv1.BackupTarget // with the sealed secret (nil: none or cleared)
	State  string               // active, credentials-missing
	SetMs  int64
}

// PendingActivation is a change that waits for the end of its waiting time (§3.3).
type PendingActivation struct {
	ObjectType  string // backup_target, backup_recipients
	ObjectID    string
	Target      *raftv1.BackupTarget // backup_target: the new value
	Recipients  []string             // backup_recipients: the new value
	Previous    []byte
	UntilMs     int64
	ChangeSetID string
	CreatedMs   int64
}

// BackupTargets returns the applied targets of the network, by name.
func BackupTargets(ctx context.Context, q querier, networkID string) ([]BackupTargetRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, name, kind, config, sealed_secret, state, set_ms FROM backup_targets
		WHERE network_id = ? ORDER BY name`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupTargetRow
	for rows.Next() {
		var cfg, sec []byte
		var id, name, kind string
		var r BackupTargetRow
		if err := rows.Scan(&id, &name, &kind, &cfg, &sec, &r.State, &r.SetMs); err != nil {
			return nil, err
		}
		r.Target = &raftv1.BackupTarget{}
		if err := proto.Unmarshal(cfg, r.Target); err != nil {
			return nil, err
		}
		r.Target.Id, r.Target.Name, r.Target.Kind, r.Target.SealedSecret = id, name, kind, sec
		out = append(out, r)
	}
	return out, rows.Err()
}

// PendingActivations returns the changes that wait, by object.
func PendingActivations(ctx context.Context, q querier, networkID string) ([]PendingActivation, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_type, object_id, value, previous, until_ms, change_set_id, created_ms
		FROM pending_activations WHERE network_id = ? AND object_type IN (?, ?) ORDER BY object_type, object_id`,
		networkID, pendingTarget, pendingRecipients)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingActivation
	for rows.Next() {
		var p PendingActivation
		var value []byte
		if err := rows.Scan(&p.ObjectType, &p.ObjectID, &value, &p.Previous, &p.UntilMs, &p.ChangeSetID, &p.CreatedMs); err != nil {
			return nil, err
		}
		switch p.ObjectType {
		case pendingTarget:
			p.Target = &raftv1.BackupTarget{}
			if err := proto.Unmarshal(value, p.Target); err != nil {
				return nil, err
			}
		case pendingRecipients:
			p.Recipients = splitLines(string(value))
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// BackupPolicy is the policy of the automatic backups (§3.4).
type BackupPolicy struct {
	Enabled                      bool
	IntervalMs, MaxAgeMs, WaitMs int64
	StepMs                       int64 // the time of the last BACKUP_STEP
}

// LoadBackupPolicy returns the policy of the network.
func LoadBackupPolicy(ctx context.Context, q querier, networkID string) (BackupPolicy, error) {
	var p BackupPolicy
	err := q.QueryRowContext(ctx, `SELECT backup_enabled, backup_interval_ms, backup_max_age_ms, backup_waiting_ms,
		backup_step_ms FROM networks WHERE id = ?`, networkID).Scan(&p.Enabled, &p.IntervalMs, &p.MaxAgeMs, &p.WaitMs, &p.StepMs)
	return p, err
}

// loadTarget returns the applied target id (ok false: none).
func loadTarget(ctx context.Context, q querier, networkID, id string) (*raftv1.BackupTarget, bool, error) {
	var cfg, sec []byte
	err := q.QueryRowContext(ctx, `SELECT config, sealed_secret FROM backup_targets WHERE network_id = ? AND id = ?`,
		networkID, id).Scan(&cfg, &sec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	t := &raftv1.BackupTarget{}
	if err := proto.Unmarshal(cfg, t); err != nil {
		return nil, false, err
	}
	t.SealedSecret = sec
	return t, true, nil
}

// putTarget writes an applied target, active.
func (c *changeSet) putTarget(ctx context.Context, t *raftv1.BackupTarget) error {
	return putTargetRow(ctx, c.apply, c.net.id, t, c.now)
}

func putTargetRow(ctx context.Context, a *apply, networkID string, t *raftv1.BackupTarget, now int64) error {
	cfg, err := targetConfig(t)
	if err != nil {
		return err
	}
	var sec any
	if len(t.GetSealedSecret()) > 0 {
		sec = t.GetSealedSecret()
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name, config = excluded.config,
		sealed_secret = excluded.sealed_secret, state = 'active', set_ms = excluded.set_ms`,
		t.GetId(), networkID, t.GetName(), t.GetKind(), cfg, sec, now)
	return err
}

// targetObject is the webhook object of a target: its ID and name, and the location in clear (§3.8).
func targetObject(t *raftv1.BackupTarget) WebhookObject {
	name := t.GetName() + " (" + t.GetKind()
	switch t.GetKind() {
	case TargetS3:
		name += " " + t.GetEndpoint() + "/" + t.GetBucket() + "/" + t.GetPrefix()
	case TargetWebDAV:
		name += " " + t.GetEndpoint()
	}
	return WebhookObject{Type: pendingTarget, ID: t.GetId(), Name: name + ")", Verified: true}
}

// setBackupTarget is operation 84 (plan 44 §3.1, §3.3): an owner (the approver role owner, review.go).
func (c *changeSet) setBackupTarget(ctx context.Context, o *raftv1.SetBackupTarget) error {
	if err := c.require(rolesRBAC, "SetBackupTarget"); err != nil {
		return err
	}
	t := o.GetTarget()
	if err := checkBackupTarget(t); err != nil {
		return err
	}
	old, exists, err := loadTarget(ctx, c.tx, c.net.id, t.GetId())
	if err != nil {
		return err
	}
	if exists && old.GetKind() != t.GetKind() {
		return reject("SetBackupTarget: the kind of target %s is %s: remove it and set a new one", t.GetId(), old.GetKind())
	}
	// The name is unique among the applied targets and the new targets that wait.
	var other string
	err = c.tx.QueryRowContext(ctx, `SELECT id FROM backup_targets WHERE network_id = ? AND name = ? AND id != ?`,
		c.net.id, t.GetName(), t.GetId()).Scan(&other)
	if err == nil {
		return reject("SetBackupTarget: the name %q is taken", t.GetName())
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	pend, err := PendingActivations(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	count := 0
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM backup_targets WHERE network_id = ? AND id != ?`, c.net.id,
		t.GetId()).Scan(&count); err != nil {
		return err
	}
	for _, p := range pend {
		if p.ObjectType != pendingTarget || p.ObjectID == t.GetId() {
			continue
		}
		if p.Target.GetName() == t.GetName() {
			return reject("SetBackupTarget: the name %q is taken by a target that waits", t.GetName())
		}
		if _, applied, err := loadTarget(ctx, c.tx, c.net.id, p.ObjectID); err != nil {
			return err
		} else if !applied {
			count++
		}
	}
	if count >= maxBackupTargets {
		return reject("SetBackupTarget: at most %d targets", maxBackupTargets)
	}
	// The spool target, a new secret at the same location (question 372) and break-glass (44-C) apply at once.
	now := t.GetKind() == TargetSpool || (exists && sameLocation(old, t)) || c.breakGlass
	if now {
		if _, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?
			AND object_id = ?`, c.net.id, pendingTarget, t.GetId()); err != nil {
			return err
		}
		if err := c.putTarget(ctx, t); err != nil {
			return err
		}
		if t.GetKind() != TargetSpool && !(exists && sameLocation(old, t)) {
			return webhookEvent(ctx, c.apply, c.net.id, EventBackupTargetActive, c.now, "", targetObject(t))
		}
		return nil
	}
	return c.wait(ctx, pendingTarget, t.GetId(), t, nil, targetObject(t))
}

// wait records a change that waits for the waiting time (§3.3), with the notice. value is a target or the
// recipients; a second change of the same object replaces the first one and keeps its previous value.
func (c *changeSet) wait(ctx context.Context, typ, id string, t *raftv1.BackupTarget, recipients []string, obj WebhookObject) error {
	pol, err := LoadBackupPolicy(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	var value []byte
	if t != nil {
		if value, err = (proto.MarshalOptions{Deterministic: true}).Marshal(t); err != nil {
			return err
		}
	} else {
		value = []byte(strings.Join(recipients, "\n"))
	}
	until := c.now + pol.WaitMs
	if _, err := c.tx.ExecContext(ctx, `INSERT INTO pending_activations (network_id, object_type, object_id, value, previous,
		until_ms, change_set_id, created_ms) VALUES (?, ?, ?, ?, NULL, ?, ?, ?) ON CONFLICT (network_id, object_type, object_id)
		DO UPDATE SET value = excluded.value, until_ms = excluded.until_ms, change_set_id = excluded.change_set_id,
		created_ms = excluded.created_ms`, c.net.id, typ, id, value, until, c.id, c.now); err != nil {
		return err
	}
	obj.Name = clip64(obj.Name)
	return webhookEvent(ctx, c.apply, c.net.id, EventBackupTargetPending, c.now, "", obj,
		WebhookObject{Type: "until", ID: time.UnixMilli(until).UTC().Format(time.RFC3339), Verified: true},
		WebhookObject{Type: "user", ID: c.author, Verified: true})
}

// removeBackupTarget is operation 85 (high, an owner): the applied target and a change that waits.
func (c *changeSet) removeBackupTarget(ctx context.Context, o *raftv1.RemoveBackupTarget) error {
	if err := c.require(rolesRBAC, "RemoveBackupTarget"); err != nil {
		return err
	}
	r1, err := c.tx.ExecContext(ctx, `DELETE FROM backup_targets WHERE network_id = ? AND id = ?`, c.net.id, o.GetId())
	if err != nil {
		return err
	}
	r2, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ? AND object_id = ?`,
		c.net.id, pendingTarget, o.GetId())
	if err != nil {
		return err
	}
	n1, _ := r1.RowsAffected()
	n2, _ := r2.RowsAffected()
	if n1+n2 == 0 {
		return reject("RemoveBackupTarget: no target %s", o.GetId())
	}
	return c.exec(ctx, `DELETE FROM backup_records WHERE network_id = ? AND target_id = ?`, c.net.id, o.GetId())
}

// cancelBackupTarget is operation 86 (medium): each active owner alone cancels a change that waits (§3.3). A target
// goes back to its applied value (a new target goes); the recipients go back to the value before the change.
func (c *changeSet) cancelBackupTarget(ctx context.Context, o *raftv1.CancelBackupTarget) error {
	if !c.roles["owner"] {
		return reject("CancelBackupTarget needs the role owner")
	}
	typ := pendingTarget
	if o.GetId() == BackupRecipientsID {
		typ = pendingRecipients
	}
	var value, previous []byte
	err := c.tx.QueryRowContext(ctx, `SELECT value, previous FROM pending_activations WHERE network_id = ? AND object_type = ?
		AND object_id = ?`, c.net.id, typ, o.GetId()).Scan(&value, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("CancelBackupTarget: no change of %s waits", o.GetId())
	}
	if err != nil {
		return err
	}
	if _, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ? AND object_id = ?`,
		c.net.id, typ, o.GetId()); err != nil {
		return err
	}
	obj := WebhookObject{Type: typ, ID: o.GetId(), Verified: true}
	if typ == pendingRecipients {
		if _, err := c.tx.ExecContext(ctx, `UPDATE networks SET backup_recipients = ? WHERE id = ?`, string(previous),
			c.net.id); err != nil {
			return err
		}
	} else {
		t := &raftv1.BackupTarget{}
		if err := proto.Unmarshal(value, t); err != nil {
			return err
		}
		obj = targetObject(t)
	}
	return webhookEvent(ctx, c.apply, c.net.id, EventBackupTargetCancelled, c.now, "", obj,
		WebhookObject{Type: "user", ID: c.author, Verified: true})
}

// recipientsWait is the waiting time of new recipients (44-A, question 331): they apply at once (the spool and the
// manual backup use them), the uploads to the remote targets wait. The previous value stays for a cancel.
func (c *changeSet) recipientsWait(ctx context.Context, before []string, after []string) error {
	if on, err := backupTargetsGate(ctx, c.apply); err != nil || !on {
		return err
	}
	if c.breakGlass {
		_, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?`,
			c.net.id, pendingRecipients)
		return err
	}
	var previous []byte
	err := c.tx.QueryRowContext(ctx, `SELECT previous FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		c.net.id, pendingRecipients).Scan(&previous)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		previous = []byte(strings.Join(before, "\n"))
	case err != nil:
		return err
	}
	if err := c.wait(ctx, pendingRecipients, BackupRecipientsID, nil, after,
		WebhookObject{Type: pendingRecipients, ID: BackupRecipientsID, Name: "the recipients of the backups", Verified: true}); err != nil {
		return err
	}
	_, err = c.tx.ExecContext(ctx, `UPDATE pending_activations SET previous = ? WHERE network_id = ? AND object_type = ?`,
		previous, c.net.id, pendingRecipients)
	return err
}

// setBackupPolicy is operation 87 (high, an owner; a shorter waiting time has the approver role owner).
func (c *changeSet) setBackupPolicy(ctx context.Context, o *raftv1.SetBackupPolicy) error {
	if err := c.require(rolesRBAC, "SetBackupPolicy"); err != nil {
		return err
	}
	in := func(v int64, lo, hi time.Duration) bool { return v >= lo.Milliseconds() && v <= hi.Milliseconds() }
	switch {
	case !in(o.GetIntervalMs(), minBackupInterval, maxBackupInterval):
		return reject("SetBackupPolicy: the interval: 1 hour to 7 days")
	case !in(o.GetMaxAgeMs(), time.Duration(o.GetIntervalMs())*time.Millisecond+time.Hour, maxBackupMaxAge):
		return reject("SetBackupPolicy: the maximum age: the interval plus 1 hour, to 30 days")
	case !in(o.GetWaitingMs(), minBackupWaiting, maxBackupWaiting):
		return reject("SetBackupPolicy: the waiting time: 24 hours to 30 days")
	}
	old, err := LoadBackupPolicy(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET backup_enabled = ?, backup_interval_ms = ?, backup_max_age_ms = ?,
		backup_waiting_ms = ? WHERE id = ?`, o.GetEnabled(), o.GetIntervalMs(), o.GetMaxAgeMs(), o.GetWaitingMs(), c.net.id); err != nil {
		return err
	}
	if old.Enabled && !o.GetEnabled() {
		return webhookEvent(ctx, c.apply, c.net.id, EventBackupDisabled, c.now, "",
			WebhookObject{Type: "user", ID: c.author, Verified: true})
	}
	return nil
}

// shorterWaiting reports whether o makes the waiting time shorter (the approver role owner, §3.4).
func shorterWaiting(ctx context.Context, a *apply, networkID string, o *raftv1.SetBackupPolicy) (bool, error) {
	p, err := LoadBackupPolicy(ctx, a.tx, networkID)
	return o.GetWaitingMs() < p.WaitMs, err
}

// applyBackupStep is the node command BACKUP_STEP (§3.3): the end of the waiting times at the time of a freshness
// statement of the voters, not at the clock of one node (as CONSENT_STEP).
func applyBackupStep(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.BackupStep{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed BackupStep")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	at, err := freshness.Verify(p.GetFreshness(), a.cfg.NetworkFingerprint, chain.Current())
	if err != nil {
		return reject("the freshness statement: %v", err)
	}
	now := at.UnixMilli()
	var last int64
	if err := a.tx.QueryRowContext(ctx, `SELECT backup_step_ms FROM networks WHERE id = ?`, net.id).Scan(&last); err != nil {
		return err
	}
	if now <= last {
		return reject("the freshness statement (%d) is not newer than the last step (%d)", now, last)
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET backup_step_ms = ? WHERE id = ?`, now, net.id); err != nil {
		return err
	}
	pend, err := PendingActivations(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	for _, p := range pend {
		if p.UntilMs > now {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?
			AND object_id = ?`, net.id, p.ObjectType, p.ObjectID); err != nil {
			return err
		}
		obj := WebhookObject{Type: p.ObjectType, ID: p.ObjectID, Name: "the recipients of the backups", Verified: true}
		if p.ObjectType == pendingTarget {
			if err := putTargetRow(ctx, a, net.id, p.Target, now); err != nil {
				return err
			}
			obj = targetObject(p.Target)
		}
		if err := webhookEvent(ctx, a, net.id, EventBackupTargetActive, now, "", obj); err != nil {
			return err
		}
	}
	// Release 0.40 (plan 47 §5.2): an active target changes the privacy notice (a network without a generated document
	// does not change).
	if _, err := refreshGenerated(ctx, a.tx, net.id, now); err != nil {
		return err
	}
		// A lowering of the approval requirements (plan 50 §4) uses the same time of the voters.
	low, until, _, err := PendingLowering(ctx, a.tx, net.id)
	if err != nil || low == nil || until > now {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		net.id, pendingApprovals); err != nil {
		return err
	}
	return activateApprovals(ctx, a, net.id, low, now)
}

// RecipientsWaiting reports whether a change of the recipients waits (44-A): the uploads to the remote targets wait.
func RecipientsWaiting(ctx context.Context, q querier, networkID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		networkID, pendingRecipients).Scan(&n)
	return n > 0, err
}

// clearBackupSecrets removes the secrets of the targets that the lost credential key sealed (the restore, as S-101):
// the remote targets get the state credentials-missing, a change that waits goes (its secret can not open); an owner
// sets the secret again. The spool target continues.
func clearBackupSecrets(ctx context.Context, a *apply, networkID string) error {
	if _, err := a.tx.ExecContext(ctx, `UPDATE backup_targets SET sealed_secret = NULL, state = 'credentials-missing'
		WHERE network_id = ? AND kind != 'spool'`, networkID); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		networkID, pendingTarget)
	return err
}

// resealBackupSecrets puts the secrets of the targets, sealed to the new credential key, into the state
// (RotateCredentialKey, as the webhook: S-74). A secret that the node could not open is not in the list: the
// applied target gets credentials-missing, a change that waits goes.
func resealBackupSecrets(ctx context.Context, a *apply, networkID string, secrets []*raftv1.SealedBackupSecret) error {
	on, err := backupTargetsGate(ctx, a)
	if err != nil {
		return err
	}
	if !on {
		return nil // S-151: a node of release 0.36 does not know the field: it ignores it
	}
	type key struct {
		id      string
		pending bool
	}
	got := map[key][]byte{}
	for _, s := range secrets {
		k := key{s.GetTargetId(), s.GetPending()}
		if _, dup := got[k]; dup || len(s.GetData()) < 48 || len(s.GetData()) > maxBackupTargetSecret {
			return reject("the secret of the backup target %s: duplicate or size", s.GetTargetId())
		}
		got[k] = s.GetData()
	}
	targets, err := BackupTargets(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if len(t.Target.GetSealedSecret()) == 0 {
			continue
		}
		k := key{t.Target.GetId(), false}
		data := got[k]
		delete(got, k)
		state := "active"
		if data == nil {
			state = "credentials-missing"
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE backup_targets SET sealed_secret = ?, state = ? WHERE id = ?`, data, state,
			t.Target.GetId()); err != nil {
			return err
		}
	}
	pend, err := PendingActivations(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	for _, p := range pend {
		if p.ObjectType != pendingTarget || len(p.Target.GetSealedSecret()) == 0 {
			continue
		}
		k := key{p.ObjectID, true}
		data := got[k]
		delete(got, k)
		if data == nil {
			if _, err := a.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?
				AND object_id = ?`, networkID, pendingTarget, p.ObjectID); err != nil {
				return err
			}
			continue
		}
		p.Target.SealedSecret = data
		value, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.Target)
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE pending_activations SET value = ? WHERE network_id = ? AND object_type = ?
			AND object_id = ?`, value, networkID, pendingTarget, p.ObjectID); err != nil {
			return err
		}
	}
	if len(got) > 0 {
		return reject("a secret of a backup target that the state does not have")
	}
	return nil
}

// BackupSecrets are the sealed secrets of the targets (the applied ones and the changes that wait), for the rotation
// of the credential key.
func BackupSecrets(ctx context.Context, q querier, networkID string) ([]*raftv1.SealedBackupSecret, error) {
	targets, err := BackupTargets(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	var out []*raftv1.SealedBackupSecret
	for _, t := range targets {
		if len(t.Target.GetSealedSecret()) > 0 {
			out = append(out, &raftv1.SealedBackupSecret{TargetId: t.Target.GetId(), Data: t.Target.GetSealedSecret()})
		}
	}
	pend, err := PendingActivations(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	for _, p := range pend {
		if p.ObjectType == pendingTarget && len(p.Target.GetSealedSecret()) > 0 {
			out = append(out, &raftv1.SealedBackupSecret{TargetId: p.ObjectID, Pending: true, Data: p.Target.GetSealedSecret()})
		}
	}
	return out, nil
}

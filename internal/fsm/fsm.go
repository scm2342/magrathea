// Package fsm is the replicated state machine (plans/07, plans/15, plans/16). Each Raft log entry is a signed
// envelope with one typed command. Apply is deterministic: it does not read the clock and does not make random
// values. All nodes thus have the same state at the same index.
//
// Apply has three results:
//   - applied: the command changed the state.
//   - rejected: the command is invalid (signature, content, state). It changes nothing, but the rejection is
//     recorded. All nodes reject the same entries, because the checks only use the entry and the state.
//   - error: the node must stop. Either the command type or version is unknown to this binary (plans/08: a node
//     stops at an entry that it does not know, and continues after an upgrade), or the database failed. The
//     applied index does not change, so the node applies the entry again after the restart.
package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// maxEntrySize is the largest entry: a signed body of the maximum size and its signatures.
const maxEntrySize = sign.MaxBodySize + 1<<20

// ErrUnknownCommand means that this binary does not know the command type or version of an entry.
var ErrUnknownCommand = errors.New("fsm: unknown command type or version")

// Config is the configuration of the state machine.
type Config struct {
	// NetworkFingerprint is the trust anchor: the SHA-256 of the body of manifest version 1 (plans/16). The
	// first node calculates it at `server init`; other nodes get it from the join descriptor or the invitation.
	NetworkFingerprint []byte
	// CheckpointEvery is the distance of the checkpoints in Raft indexes (ADR-0042); 0: 1024. Tests use less. All
	// nodes of a cluster must have the same value.
	CheckpointEvery uint64
}

// Config returns the configuration of the state machine (raftnode: the state machine of a snapshot restore).
func (f *FSM) Config() Config { return f.cfg }

// DefaultCheckpointEvery is the distance of the checkpoints (ADR-0042).
const DefaultCheckpointEvery = 1024

// FSM applies log entries to the state database (store.KindState).
type FSM struct {
	db  *sql.DB
	cfg Config
}

// New returns a state machine on db.
func New(db *sql.DB, cfg Config) (*FSM, error) {
	if len(cfg.NetworkFingerprint) != 32 {
		return nil, errors.New("fsm: the network fingerprint must have 32 bytes")
	}
	return &FSM{db: db, cfg: cfg}, nil
}

// Result is the result of Apply.
type Result struct {
	Index   uint64
	Skipped bool   // the entry was applied before (index <= applied index)
	Reason  string // not empty: the command was rejected
	// Checkpoint: this entry is the first of the state machine at or after a multiple of CheckpointEvery, or an
	// accepted Checkpoint command: the state after it is a checkpoint (ADR-0042), the same index on each node.
	Checkpoint bool
}

// Rejected reports whether the command was rejected.
func (r Result) Rejected() bool { return r.Reason != "" }

// rejection is the error of a handler for an invalid command.
type rejection struct{ reason string }

func (r *rejection) Error() string { return "rejected: " + r.reason }

func reject(format string, args ...any) error { return &rejection{fmt.Sprintf(format, args...)} }

// handler applies one command. It returns a *rejection for an invalid command; other errors stop the node.
type handler func(ctx context.Context, a *apply) error

// apply is the context of one entry.
type apply struct {
	tx    *sql.Tx
	cfg   *Config
	index uint64
	env   *raftv1.Envelope
	// sealed: the seal was checked (the feature is enabled); hwm is the newest time of the state before this entry
	// (seal.go).
	sealed bool
	hwm    int64
	// rotated: the node keys before a rotation in this entry (F11c): the sessions of the approvals of the change
	// set that rotates them were signed with them.
	rotated map[string][]byte
	// events counts the webhook events of this entry (their IDs, webhook.go).
	events int
	// audits counts the audit lines that the state machine writes in this entry (their IDs, gatekeeper_verdicts.go).
	audits int
	// queued are the devices of the local queue of a node that commit in this entry (identity.go, question 660).
	queued []queuedCommit
	// scopes: the causes of the gatekeepers before an automatic change of a scope in this entry; joined: the device that
	// this entry enrolled (gatekeeper_auto.go).
	scopes *autoScopes
	joined string
}

// commands lists the command versions that this binary knows.
var commands = map[raftv1.CommandType]map[uint32]handler{
	raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK:                 {1: applyInitNetwork},
	raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE:                {1: applyEnrollDevice},
	raftv1.CommandType_COMMAND_TYPE_APPLY_CHANGE_SET:             {1: applyChangeSet, 2: applyChangeSetV2},
	raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET:           {1: applyProposeChangeSet, 2: applyProposeChangeSetV2, 3: applyProposeChangeSetV3},
	raftv1.CommandType_COMMAND_TYPE_APPROVE_CHANGE_SET:           {1: applyApproveChangeSet},
	raftv1.CommandType_COMMAND_TYPE_SET_OWN_CREDENTIAL:           {1: applySetOwnCredential},
	raftv1.CommandType_COMMAND_TYPE_REVOKE_SESSION:               {1: applyRevokeSession},
	raftv1.CommandType_COMMAND_TYPE_RECORD_TOTP_STEPS:            {1: applyRecordTOTPSteps},
	raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS:          {1: applyRecordIssuedCerts},
	raftv1.CommandType_COMMAND_TYPE_ROTATE_DEVICE_KEYS:           {1: applyRotateDeviceKeys},
	raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_SELF:           {1: applyRevokeDeviceSelf},
	raftv1.CommandType_COMMAND_TYPE_WEBHOOK_STEP:                 {1: applyWebhookStep},
	raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT:                 {1: applyRecordAlert},
	raftv1.CommandType_COMMAND_TYPE_RECORD_AUDIT_EVENTS:          {1: applyRecordAuditEvents},
	raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION:          {1: applyReportNodeVersion},
	raftv1.CommandType_COMMAND_TYPE_SIGN_MANIFEST:                {1: applySignManifest},
	raftv1.CommandType_COMMAND_TYPE_SHARE_CREDENTIAL_KEY:         {1: applyShareCredentialKey},
	raftv1.CommandType_COMMAND_TYPE_ROTATE_CREDENTIAL_KEY:        {1: applyRotateCredentialKey},
	raftv1.CommandType_COMMAND_TYPE_RECOMMEND_VOTER:              {1: applyRecommendVoter},
	raftv1.CommandType_COMMAND_TYPE_REPORT_UNLOGGED_CERT:         {1: applyReportUnloggedCert},
	raftv1.CommandType_COMMAND_TYPE_LEASE_IP_POOL:                {1: applyLeaseIPPool},
	raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_LOCAL:          {1: applyRevokeDeviceLocal},
	raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER:              {1: applyRecoverCluster, 2: applyRestoreCluster},
	raftv1.CommandType_COMMAND_TYPE_CANARY_REPORT:                {1: applyCanaryReport},
	raftv1.CommandType_COMMAND_TYPE_END_ROLLOUT:                  {1: applyEndRollout},
	raftv1.CommandType_COMMAND_TYPE_RECORD_POSTURES:              {1: applyRecordPostures},
	raftv1.CommandType_COMMAND_TYPE_PRUNE_AUDIT:                  {1: applyPruneAudit},
	raftv1.CommandType_COMMAND_TYPE_PROPOSE_CA_ROTATION:          {1: applyProposeCARotation},
	raftv1.CommandType_COMMAND_TYPE_SIGN_CA_ROTATION:             {1: applySignCARotation},
	raftv1.CommandType_COMMAND_TYPE_PROPOSE_NODE_KEYS:            {1: applyProposeNodeKeys},
	raftv1.CommandType_COMMAND_TYPE_SIGN_NODE_KEYS:               {1: applySignNodeKeys},
	raftv1.CommandType_COMMAND_TYPE_CHECKPOINT:                   {1: applyCheckpoint},
	raftv1.CommandType_COMMAND_TYPE_DEVICE_FEATURE_STEP:          {1: applyDeviceFeatureStep},
	raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST:           {1: applyReleaseLeaseHost},
	raftv1.CommandType_COMMAND_TYPE_DEVICE_EXPIRY_STEP:           {1: applyDeviceExpiryStep},
	raftv1.CommandType_COMMAND_TYPE_DEVICE_DEBUG_SESSION:         {1: applyDeviceDebugSession},
	raftv1.CommandType_COMMAND_TYPE_DEBUG_QUERY:                  {1: applyDebugQuery},
	raftv1.CommandType_COMMAND_TYPE_DEBUG_ANSWER:                 {1: applyDebugAnswer},
	raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS:            {1: applySignEntitlements},
	raftv1.CommandType_COMMAND_TYPE_REPORT_PRESENCE:              {1: applyReportPresence},
	raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS:                 {1: applyReportPaths},
	raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE:           {1: applyEnrollOidcDevice},
	raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN:             {1: applyRecordIdpLogin},
	raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH:           {1: applyRecordIdpRefresh},
	raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE:         {1: applyTakeRefresherLease},
	raftv1.CommandType_COMMAND_TYPE_RECORD_WEB_CODE:              {1: applyRecordWebCode},
	raftv1.CommandType_COMMAND_TYPE_RECORD_LOGOUT:                {1: applyRecordLogout},
	raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST:        {1: applyRecordAccessRequest},
	raftv1.CommandType_COMMAND_TYPE_APPLY_SCIM:                   {1: applyApplyScim},
	raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN:         {1: applyConfirmDeviceLogin},
	raftv1.CommandType_COMMAND_TYPE_RECORD_CONSENT:               {1: applyRecordConsent}, // release 0.35 (plan 47)
	raftv1.CommandType_COMMAND_TYPE_CONSENT_STEP:                 {1: applyConsentStep},
	raftv1.CommandType_COMMAND_TYPE_BACKUP_STEP:                  {1: applyBackupStep},
	raftv1.CommandType_COMMAND_TYPE_RECORD_BACKUP:                {1: applyRecordBackup},
	raftv1.CommandType_COMMAND_TYPE_REQUEST_BACKUP:               {1: applyRequestBackup},
	raftv1.CommandType_COMMAND_TYPE_RECORD_CREDENTIAL_KEY:        {1: applyRecordCredentialKey},
	raftv1.CommandType_COMMAND_TYPE_RECORD_GRANT:                 {1: applyRecordGrant},               // release 0.40 (plan 47 §6.1)
	raftv1.CommandType_COMMAND_TYPE_RECORD_WIREGUARD_BRIDGE_KEYS: {1: applyRecordWireGuardBridgeKeys}, // release 0.50 (plan 58 §9)
	raftv1.CommandType_COMMAND_TYPE_REPORT_PEER_CONTACT:          {1: applyReportPeerContact},         // release 0.50 (plan 58 §6)
	raftv1.CommandType_COMMAND_TYPE_RECORD_SERVICE_KEYS:          {1: applyRecordServiceKeys},         // release 0.51 (plan 61 §5)
	raftv1.CommandType_COMMAND_TYPE_SERVICE_REQUEST:              {1: applyServiceRequest},            // release 0.51 (plan 61 §4.3)
	raftv1.CommandType_COMMAND_TYPE_BACKUP_KEY_CHALLENGE:         {1: applyBackupKeyChallenge},        // release 0.40 (plan 47 §7.4)
	raftv1.CommandType_COMMAND_TYPE_K8S_REQUEST:                  {1: applyK8sRequest},                // release 0.47 (plan 56 §6)
	raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY:             {1: applyEnrollK8sProxy},            // release 0.47 (plan 56 §5.4)
	raftv1.CommandType_COMMAND_TYPE_ENROLL_WORKLOAD:              {1: applyEnrollWorkload},            // release 0.58 (plan 73 §3)
	raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW:                {1: applyReportWindow},              // release 0.53 (plan 65 §3.6)
	raftv1.CommandType_COMMAND_TYPE_REPORT_READ:                  {1: applyReportRead},                // release 0.53 (plan 65 §4)
	raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH:         {1: applyStartIdentityEpoch},        // release 0.60 (plan 77 §4.4)
	raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS:          {1: applyGatekeeperVerdicts},        // release 0.60 (plan 79 §4.3)
}

// AppliedIndex returns the index and term of the last applied entry.
func (f *FSM) AppliedIndex(ctx context.Context) (index, term uint64, err error) {
	err = f.db.QueryRowContext(ctx, `SELECT applied_index, applied_term FROM fsm_state`).Scan(&index, &term)
	return index, term, err
}

// Apply applies the log entry data at index and term, in one transaction.
func (f *FSM) Apply(ctx context.Context, index, term uint64, data []byte) (res Result, err error) {
	res.Index = index
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil || res.Skipped {
			_ = tx.Rollback()
		}
	}()
	var applied uint64
	if err := tx.QueryRowContext(ctx, `SELECT applied_index FROM fsm_state`).Scan(&applied); err != nil {
		return res, err
	}
	if index <= applied {
		res.Skipped = true
		return res, nil
	}
	every := f.cfg.CheckpointEvery
	if every == 0 {
		every = DefaultCheckpointEvery
	}
	res.Checkpoint = applied > 0 && index/every > applied/every
	// F2 of plan 77: the triggers of migration 94 write identity_dirty also before the gate; it is empty between two
	// entries, so the state is the same on nodes that migrated at different indexes.
	if err := emptyIdentityDirty(ctx, tx); err != nil {
		return res, err
	}

	// The ratchet of the feature gate (F23): a feature that the cluster enabled and that this binary does not know
	// stops this node, as an unknown command does, until an upgrade.
	if f, err := unknownEnabled(ctx, tx); err != nil {
		return res, err
	} else if f != "" {
		return res, fmt.Errorf("%w: entry %d: the cluster enabled the feature %s", ErrUnknownCommand, index, f)
	}
	env := &raftv1.Envelope{}
	var h handler
	if len(data) > maxEntrySize {
		res.Reason = "entry too large"
	} else if err := proto.Unmarshal(data, env); err != nil {
		res.Reason = "malformed envelope"
	} else {
		// The feature gate (features.go): the same result on old and new nodes.
		h = commands[env.GetType()][env.GetVersion()]
		lack, err := featureLack(ctx, &apply{tx: tx, cfg: &f.cfg, index: index, env: env},
			featureCmd(env.GetType(), env.GetVersion()))
		switch {
		case err != nil:
			return res, err
		case len(lack) > 0:
			h = nil
			res.Reason = fmt.Sprintf("%s version %d needs a newer Magrathea on the nodes %s", env.GetType(),
				env.GetVersion(), strings.Join(lack, ", "))
		case h == nil:
			return res, fmt.Errorf("%w: entry %d: %s version %d", ErrUnknownCommand, index, env.GetType(), env.GetVersion())
		}
	}

	if h != nil {
		if _, err := tx.ExecContext(ctx, `SAVEPOINT command`); err != nil {
			return res, err
		}
		herr := runHandler(ctx, func(ctx context.Context, a *apply) error {
			if err := checkSeal(ctx, a); err != nil {
				return err
			}
			if err := h(ctx, a); err != nil {
				return err
			}
			// S-685: SCIM and the identity rules changed the scope of a gatekeeper (the brake, the audit lines, the events).
			if err := settleScopes(ctx, a); err != nil {
				return err
			}
			// Plan 77 §4.2: the reductions of the identity of the callers, after each accepted handler. An error of the
			// database halts as in a handler; a bug is a rejection: the command changes nothing, no reduction is missed.
			return recordReductions(ctx, a)
		}, &apply{tx: tx, cfg: &f.cfg, index: index, env: env})
		if r := asRejection(herr); r != nil {
			res.Reason = r.reason
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO command`); err != nil {
				return res, err
			}
		} else if herr != nil && halts(herr) {
			return res, fmt.Errorf("fsm: entry %d (%s): %w", index, env.GetType(), herr)
		} else if herr != nil {
			// The state machine is total (F15): an error that depends only on the entry is a rejection on each node.
			res.Reason = "internal error (a bug of Magrathea): " + herr.Error()
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO command`); err != nil {
				return res, err
			}
		}
		if _, err := tx.ExecContext(ctx, `RELEASE command`); err != nil {
			return res, err
		}
	}
	if res.Reason == "" && h != nil && env.GetType() == raftv1.CommandType_COMMAND_TYPE_CHECKPOINT {
		res.Checkpoint = true // a checkpoint on request (ADR-0046)
	}
	if res.Reason != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO command_rejections VALUES (?, ?, ?, ?, ?)`,
			index, int64(env.GetType()), env.GetVersion(), env.GetSigner(), res.Reason); err != nil {
			return res, err
		}
	}
	if err := emptyIdentityDirty(ctx, tx); err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fsm_state SET applied_index = ?, applied_term = ?`, index, term); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

// runHandler runs a handler; a panic (a bug that the content of the entry triggers) is an error, not a crash of the
// node (F15).
func runHandler(ctx context.Context, h handler, a *apply) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return h(ctx, a)
}

// halts reports whether an error of a handler stops the state machine (F15). Only the environment of this node
// halts it: an enabled feature that this binary does not know (ErrUnknownCommand: stop until the upgrade), a
// cancelled context, and the errors of SQLite for the storage, the memory and the locks. All other errors depend
// only on the entry and the state, thus they are the same on each node: a rejection.
func halts(err error) bool {
	if errors.Is(err, ErrUnknownCommand) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_PERM, sqlite3.SQLITE_ABORT, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_NOMEM,
			sqlite3.SQLITE_READONLY, sqlite3.SQLITE_INTERRUPT, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CORRUPT,
			sqlite3.SQLITE_FULL, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_PROTOCOL, sqlite3.SQLITE_NOTADB:
			return true
		}
	}
	return false
}

// Transient reports whether an error of Apply is a lock of the database that ends (F01: another transaction, for
// example a preview, holds the write lock longer than the busy timeout). The caller tries again.
func Transient(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return true
		}
	}
	return false
}

// asRejection returns the rejection in err. A constraint violation of the schema (the second barrier, plans/15)
// is also a rejection: it is deterministic, and a stop at this entry would stop all nodes.
func asRejection(err error) *rejection {
	if err == nil {
		return nil
	}
	var r *rejection
	if errors.As(err, &r) {
		return r
	}
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_CONSTRAINT {
		return &rejection{"constraint: " + se.Error()}
	}
	return nil
}

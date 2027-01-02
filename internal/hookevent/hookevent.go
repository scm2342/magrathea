// Package hookevent has the kinds of the webhook events (release 0.33, plan 41 §2.3, ADR-0068). It has no
// dependencies, so that the frontends can use it without the state machine (no SQLite on MIPS).
package hookevent

// The kinds of the webhook events.
const (
	DevicePending   = "device.pending"             // a device waits for an approval
	ChangeProposed  = "change_set.proposed"        // a change set waits for more approvals
	AccessRequested = "access.requested"           // an access request waits
	ScimHeld        = "scim.held"                  // the SCIM brake holds deactivations
	UnloggedCert    = "alert.unlogged_certificate" // a certificate that is not in an issue log
	LogDiverged     = "alert.log_diverged"         // a node refuses a log that differs (S-45)
	OldVoter        = "alert.old_voter"            // a voter with an old state (ADR-0063)
	SignerRefused   = "alert.signer_refused"       // a signer refuses to sign (S-08)
	ConfigRollback  = "alert.config_rollback"      // a device reports a rollback of its configuration
	// The network access limit (release 0.55, plan 68; S-567): a membership of the IdP (the identity rules or SCIM)
	// made a limit of a device longer; an IdP did not ask for the login again (no fresh auth_time) with a short limit.
	LimitLonger = "alert.limit_longer"
	IdpAuthTime = "alert.idp_auth_time"
	// ReportsMissing (release 0.53, plan 65 §3.4): a connected device sent no report for more than 3 intervals; the
	// leader records the devices of a day after its end. A hint, not a proof (one node can make it false).
	ReportsMissing = "alert.reports_missing"
	// IdentityLimit (release 0.60, ADR-0104 item 9): the identity of the caller of a service identity, a Kubernetes
	// publication or a workload class started to wait for the limit (more callers than the limit: no table); the leader
	// records it at the change from another state, and again after a change of the leader.
	IdentityLimit = "alert.identity_limit"
	// GatekeeperEnded (release 0.60, plan 79 §4.7, question 659): the causes of a revoked or expired gatekeeper ended.
	GatekeeperEnded = "alert.gatekeeper_ended"
	// The alerts of a gatekeeper (release 0.60, plan 79 §4.5 to §4.7): the brake held a new restriction; the expiry
	// comes in 30 or 7 days; a gatekeeper is paused (once a day); a device got a second exemption in 30 days.
	GatekeeperBrake             = "alert.gatekeeper_brake"
	GatekeeperExpiring          = "alert.gatekeeper_expiring"
	GatekeeperPaused            = "alert.gatekeeper_paused"
	GatekeeperExemptionRepeated = "alert.gatekeeper_exemption_repeated"
	// GatekeeperRestricted and GatekeeperReleased (release 0.60, plan 79 §4.10): a verdict of a gatekeeper started a
	// cause of devices, or a cause of a gatekeeper ended (an ok, or the end of the verdict).
	GatekeeperRestricted = "gatekeeper.restricted"
	GatekeeperReleased   = "gatekeeper.released"
	// ConsentRestricted: the gate of the documents restricted devices (release 0.35, plan 47 §4.6, S-116).
	ConsentRestricted = "consent.restricted"
	// RoleLapsed: roles lapsed without their attestation (release 0.40, plan 47 §7.1).
	RoleLapsed = "role.lapsed"
	// The automatic backups (release 0.37, plan 44 §3.8).
	BackupTargetPending   = "backup.target_pending"   // a new or changed target (or new recipients) waits
	BackupTargetActive    = "backup.target_active"    // the waiting time ended: the change applies
	BackupTargetCancelled = "backup.target_cancelled" // an owner cancelled a change that waited
	BackupDisabled        = "backup.disabled"         // the automatic backups are off
	BackupFailed          = "backup.failed"           // an upload to a target failed
	BackupStale           = "alert.backup_stale"      // the newest good backup is older than the maximum age
	BackupMissing         = "alert.backup_missing"    // the check of a second node did not find a backup
	// The approval requirements (release 0.38, plan 50 §4).
	ApprovalsLoweringPending   = "approvals.lowering_pending"   // a lowering of the approval requirements waits
	ApprovalsLoweringActive    = "approvals.lowering_active"    // the waiting time ended: the lowering applies
	ApprovalsLoweringCancelled = "approvals.lowering_cancelled" // an owner or admin cancelled the lowering
)

// Kinds are all kinds, sorted.
var Kinds = []string{AccessRequested, BackupMissing, BackupStale, ConfigRollback, GatekeeperBrake, GatekeeperEnded,
	GatekeeperExemptionRepeated, GatekeeperExpiring, GatekeeperPaused, IdentityLimit, IdpAuthTime, LimitLonger, LogDiverged,
	OldVoter, ReportsMissing, SignerRefused,
	UnloggedCert, ApprovalsLoweringActive, ApprovalsLoweringCancelled, ApprovalsLoweringPending, BackupDisabled, BackupFailed, BackupTargetActive, BackupTargetCancelled, BackupTargetPending,
	ChangeProposed, ConsentRestricted, DevicePending, GatekeeperReleased, GatekeeperRestricted, RoleLapsed, ScimHeld}

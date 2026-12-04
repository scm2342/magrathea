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
	// ConsentRestricted: the gate of the documents restricted devices (release 0.35, plan 47 §4.6, S-116).
	ConsentRestricted = "consent.restricted"
)

// Kinds are all kinds, sorted.
var Kinds = []string{AccessRequested, ConfigRollback, LogDiverged, OldVoter, SignerRefused, UnloggedCert,
	ChangeProposed, ConsentRestricted, DevicePending, ScimHeld}

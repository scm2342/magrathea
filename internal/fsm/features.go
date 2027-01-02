package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/scm2342/magrathea/internal/statemodel"
)

// The feature gate (plans/23, question 97). A feature is a command version ("cmd/<type>/<version>"), an
// operation of a change set ("op/<field number>") or a part of the policy language ("policy/<name>"). A feature is enabled when it is in baseFeatures, or when each
// active server node reported it (ReportNodeVersion). The FSM checks the gate with the replicated state only, thus
// all nodes, old and new, get the same result:
//   - not enabled: each node rejects the entry (also a node that knows the feature);
//   - enabled, but unknown to this binary: this node is older than the others (or was downgraded); it stops at the
//     entry (ErrUnknownCommand) and continues after the upgrade.

// baseFeatures are the features of release 0.15.0, the first release with a network in use: each node and each
// state has them, they need no report. Do not change the list: a newer feature needs the reports of all nodes
// (and, for a device feature, question 174).
var baseFeatures = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range []string{
		"check/audit-chain", "check/clean-audit", "check/decision-roles", "check/disable-suspends", "check/envelope-seal",
		"check/host-names", "check/human-approval", "check/passkey-approval", "check/reserved-any", "check/risk-groups",
		"check/token-address", "check/token-proof", "cmd/1/1", "cmd/10/1", "cmd/11/1", "cmd/13/1", "cmd/14/1", "cmd/15/1",
		"cmd/16/1", "cmd/17/1", "cmd/18/1", "cmd/19/1", "cmd/2/1", "cmd/2/2", "cmd/20/1", "cmd/21/1", "cmd/22/1",
		"cmd/22/2", "cmd/23/1", "cmd/24/1", "cmd/25/1", "cmd/26/1", "cmd/27/1", "cmd/28/1", "cmd/29/1", "cmd/3/1",
		"cmd/3/2", "cmd/30/1", "cmd/31/1", "cmd/4/1", "cmd/6/1", "cmd/7/1", "cmd/8/1", "cmd/9/1", "credential/webauthn",
		"gate/ratchet", "key/device-p256", "key/vote", "op/1", "op/10", "op/11", "op/12", "op/13", "op/14", "op/15",
		"op/16", "op/17", "op/18", "op/19", "op/2", "op/20", "op/21", "op/22", "op/23", "op/24", "op/25", "op/26",
		"op/27", "op/28", "op/29", "op/3", "op/30", "op/31", "op/32", "op/33", "op/34", "op/35", "op/36", "op/37",
		"op/38", "op/39", "op/4", "op/40", "op/41", "op/42", "op/43", "op/44", "op/45", "op/46", "op/47", "op/48",
		"op/49", "op/5", "op/6", "op/7", "op/8", "op/9", "policy/node",
	} {
		m[f] = true
	}
	return m
}()

// knownOps are the operations (field numbers of Operation.op) that this binary applies. TestKnownOps compares
// them with the Operation message.
var knownOps = map[protowire.Number]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true,
	9: true, 10: true, 11: true, 12: true, 13: true, 14: true, 15: true, 16: true, 17: true, 18: true, 19: true, 20: true, 21: true, 22: true, 23: true, 24: true, 25: true,
	26: true, 27: true, 28: true, 29: true, 30: true, 31: true, 32: true, 33: true, 34: true, 35: true, 36: true, 37: true,
	38: true, 39: true, 40: true, 41: true, 42: true, 43: true, 44: true, 45: true, 46: true, 47: true, 48: true, 49: true,
	50: true, 51: true, 52: true, 53: true, 54: true, 55: true, 56: true, 57: true, 58: true,
	59: true, 60: true, 61: true, 62: true, 63: true, 64: true,
	65: true, 66: true, 67: true, 68: true, 69: true, 70: true, 71: true, 72: true, 73: true, 74: true, 75: true,
	76: true, 77: true, 78: true, 79: true, 80: true, 81: true, 82: true, 83: true,
	84: true, 85: true, 86: true, 87: true, 88: true, 89: true, 90: true, 91: true, 92: true, 93: true,
	94: true, 95: true, 96: true, 97: true, 98: true, 99: true, 100: true,
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true, 111: true,
	112: true, 113: true, 114: true, 115: true, 116: true, 117: true, 118: true,
	119: true, 120: true, 121: true, 122: true, 123: true,
	124: true, 125: true, 126: true, 127: true, 128: true, 129: true, 130: true, 131: true}

// otherFeatures are the features after release 0.6 that are not an operation or a command: parts of the policy
// language, and new checks of the FSM. A node of an older release has a different result for them; thus they apply
// only when all nodes report them.
var otherFeatures = []string{featurePolicyNode, featureHostNames, featureDeviceP256, featureWebAuthn, featureDisableSuspends,
	featureReservedAny, featureDecisionRoles,
	featureHumanApproval, featureCleanAudit,
	featureEnvelopeSeal, featureRatchet,
	featureTokenProof, featurePasskeyApproval,
	featureRiskGroups, featureAuditChain, featureVoteKey, featureTokenAddress,
	featureLeaseRelease, featureLeaseSize, featureAutoRestricted, featureDebugMode, featureEntitlements,
	featureIssueLog, featureFixes0231, featureFixes024, featureFixes0251, featureFixes030, featureUserDisconnect, featureFixes033,
	featureFixes0332, featureFixes034, FeatureFixes035, featureOwnerApproval, featureBackupEvents, featureApprovals,
	FeatureCredentialKey, featureFixes0392, featureRejectProposal, featureConfigDocument, featureDebugGrant, featureFixes040, featureFixes041, featureFixes042, featureFixes043, featureFixes044, featureFixes045, featurePQBackup, featureFixes046,
	FeatureConsentTypes, featurePrivacy1, featurePrivacy2, featureExitNotice1, featureCarrierGrant, featureLockedGrant,
	featureRoleAttestation, featureAccessReview, featureBreakGlassReason, featureApprovalAttestation,
	featureBackupKey, featureK8sDevice, featureDocK8s, featureKeyProtection, featureExitPublicRanges,
	featureDocWireGuard, featureK8sNames, featureLoginNames, featureDNSWildcard, featureDocServices,
	featureAttachments, featureFixes052, FeatureServiceIdentity, featureAdminSession,
	featureGrantRequired, featureReporting, FeatureCountWaiting, FeatureK8sIdentity, featureSessionLimit,
	featureEndSession, featureFixes057, featureDeviceLimit, FeatureServiceIdentitySigned,
	FeatureFixes058, featureDocWorkload, featureDebugCapture, featureFixes059, FeatureFixes060, featureIdentityCert,
	featureGatekeeper}

// FeatureCountWaiting (release 0.54, plan 67 B7, question 586) is the gate of the read call CountWaiting of the
// server: a node answers it only when all nodes have it, so that each node gives the same answer.
const FeatureCountWaiting = "api/count-waiting"

const (
	// featureUserDisconnect: the key connection.user_disconnect of the settings (release 0.33, ADR-0066, P-11).
	featureUserDisconnect = "setting/user-disconnect"
	// featureEndSession: the key connection.end_session of the settings (plan 68 §4.6, ADR-0099, CON-03).
	featureEndSession = "setting/end-session"
	// featureDebugCapture: the key debug.capture of the settings (plan 75 §7, ADR-0103, question 645).
	featureDebugCapture = "setting/debug-capture"
	// featurePolicyNode: the selector node:<name> (plans/17, question 116).
	featurePolicyNode = "policy/node"
	// featureHostNames: devices and server nodes share the names (plan 26).
	featureHostNames = "check/host-names"
	// featureDeviceP256: a device signing key in ECDSA P-256, the key of the Android Keystore (plan 28, ADR-0039).
	featureDeviceP256 = "key/device-p256"
	// featureWebAuthn: passkeys of local users: the record type webauthn and the removal of a record (plans/29).
	featureWebAuthn = "credential/webauthn"
	// featureDisableSuspends: the disable of a user suspends the devices of the user (F34 of the security review).
	featureDisableSuspends = "check/disable-suspends"
	// featureReservedAny: any is not a group name and not a login, and group:any matches nothing (F19 of the
	// security review): Nebula reads the group any as each host.
	featureReservedAny = "check/reserved-any"
	// featureDecisionRoles: a decision on the change set of another user needs the role owner or admin, and a
	// rejection of risk medium or higher a step-up (F17 of the security review).
	featureDecisionRoles = "check/decision-roles"
	// featureHumanApproval: the approval of a proposal with an origin (MCP) needs a step-up for this change set
	// (F31 of the security review).
	featureHumanApproval = "check/human-approval"
	// featureCleanAudit: the text fields of the audit events without control characters (F32 of the review).
	featureCleanAudit = "check/clean-audit"
	// featureAuditChain: the hash chain of the audit log, and no event far after the time of its entry (F22 of
	// the security review, release 0.14).
	featureAuditChain = "check/audit-chain"
	// featureVoteKey: the vote key of a server node (vote_pubkey of the manifest node; ADR-0048, F11 of the
	// security review): the manifests count it, and a voter with it signs with both keys.
	featureVoteKey = "key/vote"
	// featureEnvelopeSeal: each entry has the seal of the node that submits it; replays and old times are refused
	// (F08 and F20 of the security review).
	featureEnvelopeSeal = "check/envelope-seal"
	// featureRatchet: an enabled feature stays enabled (table enabled_features); a node can not turn a check off
	// for the cluster with a report of fewer features (F23 of the security review).
	featureRatchet = "gate/ratchet"
	// featureTokenProof: a token has the public key from its value, and an enrollment needs its signature (F21).
	featureTokenProof = "check/token-proof"
	// featurePasskeyApproval: under the policy webauthn (webauthn-high), an approval contains a passkey assertion
	// that the state machine checks; the passkeys have their public keys in plain text (F21, question 150).
	featurePasskeyApproval = "check/passkey-approval"
	// featureRiskGroups: a membership with a source group of the policy and a join token for another user are high
	// (F18 of the security review, question 151).
	featureRiskGroups = "check/risk-groups"
	// featureTokenAddress: a single-use token can have a fixed overlay address, or replace a revoked device (plan 31,
	// question 168).
	featureTokenAddress = "check/token-address"
	// featureLeaseRelease: a token address in the IP pool lease of a node waits until the node releases it
	// (ReleaseLeaseHost), instead of a refusal (release 0.16, question 175).
	featureLeaseRelease = "check/lease-release"
	// featureLeaseSize: the IP pool lease of a node is at most 1/8 of the free device addresses (release 0.16,
	// question 175).
	featureLeaseSize = "check/lease-size"
	// featureFixes0231: the checks of the security fixes of release 0.23.1 (plan 30, S-01 to S-11): the debug
	// session of a device with a user and a profile, the sessions after a SCIM deactivation, the order of a SCIM
	// PATCH, the sessions after a back-channel logout in the state machine, the begun web logins.
	featureFixes0231 = FeatureFixes0231
)

// FeatureFixes0231 is the gate of the checks of release 0.23.1 (the server uses it too).
const FeatureFixes0231 = "check/fixes-0.23.1"

// FeatureFixes024 is the gate of the checks of release 0.24 (plan 30: S-08, S-09, S-16, S-17; ADR-0057): the
// state of the signer in the version report, the lifetimes in the entitlements, the roles of a new OIDC device, the
// longer verification code.
const FeatureFixes024 = "check/fixes-0.24"

const featureFixes024 = FeatureFixes024

// fixes024 reports whether the checks of release 0.24 apply (all server nodes have the release).
func fixes024(ctx context.Context, a *apply) (bool, error) { return gateOpen(ctx, a, featureFixes024) }

// featureFixes0251: the checks of the security review of release 0.25 (the live paths: known hosts, a lower bound of
// the time, one row for an unchanged path with a history, a limit of the rows).
const featureFixes0251 = FeatureFixes0251

// FeatureFixes0251 is the gate of release 0.25.1 (the server uses it too).
const FeatureFixes0251 = "check/fixes-0.25.1"

// fixes0251 reports whether the checks of release 0.25.1 apply.
func fixes0251(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureFixes0251)
}

// featureFixes030: the checks of the security round SR-2026-12-02 (release 0.30): the approval of a device is a
// confirmation, the end of a lapse is none (S-25), and a maximum of a limit value (S-33).
const featureFixes030 = statemodel.FeatureFixes030

// featureFixes033: the checks of the security round SR-2026-12-03 (release 0.33): the time of a lease of the OIDC
// refresher is at most the tolerance after the seal of its node, and a lease of a node that is not an active
// credential node is free (S-69).
const featureFixes033 = FeatureFixes033

// FeatureFixes033 is the gate of the checks of release 0.33 (S-69, S-74); the server reads it too.
const FeatureFixes033 = "check/fixes-0.33"

// fixes033 reports whether the checks of release 0.33 apply.
func fixes033(ctx context.Context, a *apply) (bool, error) { return gateOpen(ctx, a, featureFixes033) }

// featureFixes0332: release 0.33.2: a removed owner has no per-user group (statemodel.Groups). A node of an older
// release refuses a line of the issue log, or the review of a route, for a device of a removed user.
const featureFixes0332 = "check/fixes-0.33.2"

// featureFixes034: the checks of the security round SR-2026-12-04 (release 0.34): an operation on a removed user is
// refused (S-93). A node of an older release would apply it.
const featureFixes034 = "check/fixes-0.34"

// FeatureFixes035: the fixes of the security round SR-2026-12-04b (release 0.35): the compiler gives no rule of a
// device selector to an auto-restricted device (S-114; mg:restricted is new in 0.35 and needs no gate). The compiler
// (statemodel) reads it, so that a node of 0.34 and one of 0.35 compile the same configuration until all have 0.35.
const FeatureFixes035 = "check/fixes-0.35"

// featureOwnerApproval: the approver role owner (plan 44 §3.2, questions 331 and 371): with two or more active owners,
// a change set with an operation of the role owner needs the approval of a second owner. A node of an older release
// would apply it with the approval of an admin.
const featureOwnerApproval = "check/owner-approval"

// featureBackupEvents: the webhook kinds and the alerts of the automatic backups (plan 44 §3.8). A node of an older
// release refuses them in SetWebhook and RECORD_ALERT.
const featureBackupEvents = "check/backup-events"

// FeatureCredentialKey: the credential key in the state (ADR-0078, S-157): RotateCredentialKey and ShareCredentialKey
// need the key of the state, and the rotation sets the new key. A node of an older release would not check it and
// would keep the old key in the state.
const FeatureCredentialKey = "check/credential-key"

// fixes034 reports whether the checks of release 0.34 apply (all server nodes have the release).
func fixes034(ctx context.Context, a *apply) (bool, error) { return gateOpen(ctx, a, featureFixes034) }

// featureFixes0392: the checks of the security round SR-2026-12-08 (release 0.39.2): the time of the state from a
// majority of the nodes (S-177), the bounds of RECORD_TOTP_STEPS (S-178), the time of a posture report (S-179) and the
// end of a canary rollout (S-180). A node of an older release would refuse the entries of the honest nodes after a seal
// time ahead, or apply the others.
const featureFixes0392 = "check/fixes-0.39.2"

// fixes0392 reports whether the checks of release 0.39.2 apply (all server nodes have the release).
func fixes0392(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureFixes0392)
}

// featureConfigDocument (release 0.40, plan 43 §8.5): IdpClient.keep_sealed (a node of an older release would drop the
// secret: the states would differ), and later the check of a document and its version 1.
const featureConfigDocument = "check/config-document"

// featureFixes040: the fixes of the security round SR-2026-12-09 that change a result of the state machine (release
// 0.40): DeleteGroup removes the exit offers and the settings of the group (S-196).
const featureFixes040 = "check/fixes-0.40"

// featureFixes041: the fixes of the security round SR-2026-12-10 that change a result of the state machine (release
// 0.41): a weaker required attestation (a longer grace period, another period of an access review) is critical and
// only for owners (S-244). A node of an older release would apply such a change set with two admins.
const featureFixes041 = "check/fixes-0.41"

// featureFixes042: the fixes of the security round SR-2026-12-12 that change a result of the state machine (release
// 0.42): the risk class of each operation also from the state before it (S-261: else off by PutDocument was medium);
// no new target of an attestation (S-262); a new version of a required attestation is critical and only for owners
// (S-263). A node of an older release would apply such a change set with fewer approvals.
const featureFixes042 = "check/fixes-0.42"

// featureFixes043: the fixes of the security round SR-2026-12-13 that change a result of the state machine (release
// 0.43): a limit of the open proposals of a user and of the expiry of a proposal (S-280); the enable of a user with a
// role is high (S-282). A node of an older release would record the proposals that the others refuse, or apply an
// enable with one approval.
const featureFixes043 = "check/fixes-0.43"

// featureFixes044: the fixes that change a result of the state machine (release 0.44): a confirmation of an access
// review counts for one period only (S-273, S-294): a late confirmation (in the grace period of a period without a
// confirmation) gets the last millisecond of that period; a change set with a negative creation time is refused
// (S-299: the limit of the expiry overflowed). A node of an older release would count a late confirmation also for
// the next period, and accept a change set that never expires.
const featureFixes044 = "check/fixes-0.44"

// featureFixes045: the fixes that change a result of the state machine (release 0.45): a new proposal of a user
// deletes the expired proposals of the user, and the limit counts the open proposals on each revision (S-302); each
// approval of a change set of a proposer needs the stronger step-up of the approval table (S-303). A node of an older
// release would keep the rows, and apply such a change set with the step-up of the approvers.
const featureFixes045 = "check/fixes-0.45"

// featureFixes046: the fixes that change a result of the state machine (release 0.46): a new proposal of a user keeps
// only the newest 10 proposals that the user withdrew and deletes the older ones (S-316). A node of an older release
// would keep the rows.
const featureFixes046 = "check/fixes-0.46"

// featureFixes052: the fixes that change a result of the state machine (release 0.52): a revocation of a host ends the
// identities of its services (S-443); the new names directly in the zone of a service that waits for an approval stay
// in the request until the approval (S-442). A node of an older release would keep the identities and reserve the
// names.
const featureFixes052 = "check/fixes-0.52"

// featureFixes057: the fixes that change a result of the state machine (release 0.57): a batch of the issue log removes
// the certificates that ended more than 7 days before (S-592). A node of an older release would keep the rows.
const featureFixes057 = "check/fixes-0.57"

// FeatureFixes058 is the gate of release 0.58 for the bundle: report_hosts has only the hosts that the policy gives to
// the device (S-516). The agents compare the bundles of the server nodes, so all nodes change at the same time.
const FeatureFixes058 = "check/fixes-0.58"

// featureFixes059: the fixes that change a result of the state machine (release 0.59): the revocation of an instance
// also revokes the class token that enrolled it (S-654). A node of an older release would keep the token open.
const featureFixes059 = "check/fixes-0.59"

// FeatureFixes060 is the gate of release 0.60: the webhook event alert.identity_limit (ADR-0104 item 9), and the upper
// bound of the time of an entitlement signature (S-691). A node of an older release refuses the kind in SetWebhook and
// in RECORD_ALERT, so the leader records it only after the gate; and it accepts a signature with a time ahead.
const FeatureFixes060 = "check/fixes-0.60"

// featureAdminSession (release 0.53, plan 65 §5, §6): the text of the debug grant of the generator version 3 (it names
// the history of the new tunnels and the histogram of the connect times). An agent of an older release refuses the
// version 3; a node of an older release writes the version 2.
const featureAdminSession = "check/admin-session"

// featureGrantRequired (release 0.53, plan 65 §6, questions 548 and 564): a required debug grant (with the device
// feature device/debug-grant, only owners), and the withdrawal of a required document restricts the devices at once.
const featureGrantRequired = "check/grant-required"

// featurePQBackup (release 0.46, question 457): a new setting of the backup recipients has only post-quantum age
// recipients (age1pq1…). A node of an older release accepts only X25519 recipients; existing X25519 recipients still
// work.
const featurePQBackup = FeaturePQBackup

// FeaturePQBackup is the gate of the post-quantum backup recipients (the server uses it too).
const FeaturePQBackup = "check/pq-backup"

// featureKeyProtection (plan 57 step i): the version report of a node carries how its signer keeps the wrapping key
// (credential, host, file or none), and the state keeps it for the list of the nodes. A node of an older release does not
// keep it.
const featureKeyProtection = FeatureKeyProtection

// featureExitPublicRanges (question 496, ADR-0090): the certificate of an exit node has only the public ranges, not
// 0.0.0.0/0 and ::/0 (statemodel.ExitNetworks). The voters of an older release sign the old entitlement.
const featureExitPublicRanges = statemodel.FeatureExitPublicRanges

// FeatureKeyProtection is the gate of the protection of the wrapping key in the version report (the server uses it
// too).
const FeatureKeyProtection = "check/key-protection"

// featureRejectProposal (release 0.40): the author can withdraw the own proposal (a rejection that replaces the own
// approval), and a proposal in conflict (its base revision is old) can be rejected. A node of an older release refuses
// both (the author decided already; the base revision).
const featureRejectProposal = "check/reject-proposal"

// fixes0332 reports whether the rule of release 0.33.2 applies (all server nodes have the release).
func fixes0332(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureFixes0332)
}

// fixes030 reports whether the checks of release 0.30 apply.
func fixes030(ctx context.Context, a *apply) (bool, error) { return gateOpen(ctx, a, featureFixes030) }

// enabledFixes030 runs once when the gate of release 0.30 switches on: the approvals of before (in state_since_ms of
// the devices that are not lapsed) become confirmations, because the idle computation stops to read state_since_ms.
func enabledFixes030(ctx context.Context, a *apply) error {
	_, err := a.tx.ExecContext(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, state_since_ms)
		WHERE state IN ('active', 'pending', 'quarantined')`)
	return err
}

// enabledFixes060 runs once when the gate of release 0.60 switches on (S-691): the stored entitlement signatures with a
// time ahead of the time of the state go; their voters sign again in the next round. Their reductions are recorded
// already: each change of a subject compares all its stored signatures, and the start of the gate services/identity-cert
// has the bound of each lost signature.
func enabledFixes060(ctx context.Context, a *apply) error {
	_, err := a.tx.ExecContext(ctx, `DELETE FROM entitlement_signatures WHERE time_ms > ?`, identityTime(a)+timeToleranceMs)
	return err
}

// enabledPrivacy2 writes the privacy notice of the generator version 2 when its gate opens (S-525, SR-2026-12-25): a
// network that has the identity of the caller on gets the new text without a change set.
func enabledPrivacy2(ctx context.Context, a *apply) error {
	nets, err := column(ctx, a.tx, `SELECT id FROM networks ORDER BY id`)
	if err != nil {
		return err
	}
	for _, id := range nets {
		if _, err := refreshGenerated(ctx, a, id, max(a.hwm, 1)); err != nil {
			return err
		}
	}
	return nil
}

// fixes0231 reports whether the checks of release 0.23.1 apply (all server nodes have the release).
func fixes0231(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureFixes0231)
}

// gateOpen reports whether the feature f is enabled (the node gate).
func gateOpen(ctx context.Context, a *apply, f string) (bool, error) {
	lack, err := featureLack(ctx, a, f)
	return err == nil && len(lack) == 0, err
}

func featureCmd(t raftv1.CommandType, v uint32) string { return fmt.Sprintf("cmd/%d/%d", int32(t), v) }

func featureOp(n protowire.Number) string { return fmt.Sprintf("op/%d", n) }

// Features returns the features of this binary, sorted (ReportNodeVersion).
func Features() []string {
	var out []string
	for t, vs := range commands {
		for v := range vs {
			out = append(out, featureCmd(t, v))
		}
	}
	for n := range knownOps {
		out = append(out, featureOp(n))
	}
	out = append(out, otherFeatures...)
	out = append(out, devfeature.Features...) // the node gate: all nodes know a device feature before its phases start
	out = append(out, devfeature.Host()...)   // plan 58: a server node on Linux can host a WireGuard bridge
	slices.Sort(out)
	return out
}

// featureLack returns the active nodes that do not have the feature f ("name (version)"); empty: f is enabled.
func featureLack(ctx context.Context, a *apply, f string) ([]string, error) {
	if baseFeatures[f] {
		return nil, nil
	}
	if on, err := recorded(ctx, a, f); err != nil || on {
		return nil, err
	}
	lack, err := reportLack(ctx, a, f)
	if err != nil || len(lack) > 0 {
		return lack, err
	}
	if devfeature.IsHostCapability(f) { // not a feature of the gate: the ratchet does not record it
		return nil, nil
	}
	// Enabled now: the ratchet keeps it enabled (F23; a base feature since release 0.15.0).
	res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO enabled_features VALUES (?)`, f)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, err
	}
	switch f {
	case featureFixes030:
		return nil, enabledFixes030(ctx, a)
	case FeatureFixes060:
		return nil, enabledFixes060(ctx, a)
	case featureIdentityCert: // plan 77 §4.2: the start at the gate (also in recordEnabled)
		return nil, startIdentityCert(ctx, a, false)
	}
	return nil, nil
}

// recorded reports whether the ratchet recorded the feature f.
func recorded(ctx context.Context, a *apply, f string) (bool, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, f).Scan(&n)
	return n > 0, err
}

// recordEnabled records each feature that all active nodes report, when the ratchet is enabled (after a report).
func recordEnabled(ctx context.Context, a *apply) error {
	rows, err := a.tx.QueryContext(ctx, `SELECT coalesce(v.features, '') FROM nodes n
		LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active'`)
	if err != nil {
		return err
	}
	var common map[string]bool
	for rows.Next() {
		var fs string
		if err := rows.Scan(&fs); err != nil {
			rows.Close()
			return err
		}
		next := map[string]bool{}
		for _, f := range strings.Split(fs, "\n") {
			if f != "" && (common == nil || common[f]) {
				next[f] = true
			}
		}
		common = next
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range sortedKeys(common) {
		if baseFeatures[f] || devfeature.IsHostCapability(f) {
			continue
		}
		res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO enabled_features VALUES (?)`, f)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 1 && f == featureIdle {
			if err := startIdle(ctx, a); err != nil { // release 0.28: the limits start with the gate
				return err
			}
		} else if n == 1 && f == featureFixes030 {
			if err := enabledFixes030(ctx, a); err != nil {
				return err
			}
		} else if n == 1 && f == FeatureFixes060 {
			if err := enabledFixes060(ctx, a); err != nil {
				return err
			}
		} else if n == 1 && f == featurePrivacy2 {
			if err := enabledPrivacy2(ctx, a); err != nil { // S-525: the notice names the identity at once
				return err
			}
		} else if n == 1 && f == featureIdentityCert {
			if err := startIdentityCert(ctx, a, false); err != nil { // plan 77 §4.2, §4.5
				return err
			}
		}
	}
	return nil
}

// unknownEnabled returns a recorded feature that this binary does not know (a newer node enabled it); empty: none.
func unknownEnabled(ctx context.Context, tx *sql.Tx) (string, error) {
	return unknownEnabledIn(ctx, tx, Features())
}

// unknownEnabledIn returns an enabled feature that is not in known (sorted).
func unknownEnabledIn(ctx context.Context, tx *sql.Tx, known []string) (string, error) {
	fs, err := column(ctx, tx, `SELECT feature FROM enabled_features ORDER BY feature`)
	if err != nil {
		return "", err
	}
	for _, f := range fs {
		// A capability of the host that an older build recorded: a host without it does not stop.
		if devfeature.IsHostCapability(f) {
			continue
		}
		if _, ok := slices.BinarySearch(known, f); !ok {
			return f, nil
		}
	}
	return "", nil
}

// reportLack returns the active nodes whose report does not have the feature f.
func reportLack(ctx context.Context, a *apply, f string) ([]string, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT n.name, coalesce(v.binary_version, ''), coalesce(v.features, '')
		FROM nodes n LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active' ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lack []string
	nodes := 0
	for rows.Next() {
		var name, version, features string
		if err := rows.Scan(&name, &version, &features); err != nil {
			return nil, err
		}
		nodes++
		if version == "" {
			lack = append(lack, name+" (no report)")
		} else if !slices.Contains(strings.Split(features, "\n"), f) {
			lack = append(lack, name+" ("+version+")")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if nodes == 0 {
		return []string{"(no node)"}, nil
	}
	return lack, nil
}

// opNumber returns the field number of the operation: the set field of the oneof, else the field of an operation
// that this binary does not know (the unknown fields). It rejects an operation with more than one field.
func opNumber(op *raftv1.Operation) (protowire.Number, error) {
	m := op.ProtoReflect()
	unknown := m.GetUnknown()
	if fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("op")); fd != nil {
		if len(unknown) > 0 {
			return 0, reject("operation %s with unknown fields", fd.Name())
		}
		return fd.Number(), nil
	}
	n, _, l := protowire.ConsumeField(unknown)
	if l <= 0 || l != len(unknown) {
		return 0, reject("operation without exactly one field")
	}
	if knownOps[n] {
		// A known operation as an unknown field: the wire type is wrong (F15).
		return 0, reject("operation %d is malformed", n)
	}
	return n, nil
}

// gateOp checks the feature gate of an operation. It returns a rejection when the feature is not enabled, and
// ErrUnknownCommand when it is enabled but unknown to this binary.
func (c *changeSet) gateOp(ctx context.Context, op *raftv1.Operation) error {
	n, err := opNumber(op)
	if err != nil {
		return err
	}
	lack, err := featureLack(ctx, c.apply, featureOp(n))
	if err != nil {
		return err
	}
	if len(lack) > 0 {
		return reject("operation %d needs a newer Magrathea on the nodes %s", n, strings.Join(lack, ", "))
	}
	if !knownOps[n] {
		return fmt.Errorf("%w: operation %d is enabled in the cluster, but this binary does not know it",
			ErrUnknownCommand, n)
	}
	return nil
}

var featureRE = regexp.MustCompile(`^[a-z0-9][a-z0-9/._-]{0,63}$`)

// applyReportNodeVersion stores the version and the features of the signing node (plans/23).
func applyReportNodeVersion(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportNodeVersion{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportNodeVersion")
	}
	switch fs := p.GetFeatures(); {
	case p.GetNodeId() != a.env.GetSigner():
		return reject("node %q is not the signer", p.GetNodeId())
	case len(fs) == 0 || len(fs) > 4096:
		return reject("%d features (1 to 4096)", len(fs))
	}
	if err := checkText("binary version", p.GetBinaryVersion(), 64); err != nil {
		return err
	}
	if p.GetBinaryVersion() == "" {
		return reject("no binary version")
	}
	for i, f := range p.GetFeatures() {
		if !featureRE.MatchString(f) {
			return reject("feature %q", f)
		}
		if i > 0 && f <= p.GetFeatures()[i-1] {
			return reject("features are not sorted or not unique")
		}
	}
	// The Nebula key of the node (ADR-0052): the content of the entitlement of its certificate; behind the gate (an
	// older node does not keep it).
	if k := p.GetNebulaPubkey(); len(k) > 0 {
		if on, err := gateOpen(ctx, a, featureEntitlements); err != nil {
			return err
		} else if on {
			if len(k) != 32 {
				return reject("Nebula key size")
			}
			if _, err := a.tx.ExecContext(ctx, `UPDATE nodes SET nebula_pubkey = ? WHERE id = ?`, k, p.GetNodeId()); err != nil {
				return err
			}
		}
	}
	// The share key of the node (plans/23): a new key makes the old share useless.
	if k := p.GetCredentialSharePubkey(); len(k) > 0 {
		if len(k) != 32 {
			return reject("share key size")
		}
		var cur []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT credential_share_pubkey FROM nodes WHERE id = ?`, p.GetNodeId()).Scan(&cur); err != nil {
			return err
		}
		if !bytes.Equal(cur, k) {
			for _, q := range []string{`UPDATE nodes SET credential_share_pubkey = ? WHERE id = ?`,
				`DELETE FROM credential_key_shares WHERE node_id = ?`} {
				args := []any{k, p.GetNodeId()}
				if strings.HasPrefix(q, "DELETE") {
					args = args[1:]
				}
				if _, err := a.tx.ExecContext(ctx, q, args...); err != nil {
					return err
				}
			}
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO node_versions (node_id, binary_version, features, reported_index)
		VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET
		binary_version = excluded.binary_version, features = excluded.features, reported_index = excluded.reported_index`,
		p.GetNodeId(), p.GetBinaryVersion(), strings.Join(p.GetFeatures(), "\n"), a.index)
	if err != nil {
		return err
	}
	// S-08 (release 0.24): the state of the guard of the signer of the node (empty: it can issue).
	if on, err := gateOpen(ctx, a, featureFixes024); err != nil {
		return err
	} else if on {
		if st := p.GetSignerState(); len(st) > 256 || !utf8.ValidString(st) || strings.ContainsFunc(st, unicode.IsControl) {
			return reject("the signer state: at most 256 bytes of text")
		}
		var before string
		_ = a.tx.QueryRowContext(ctx, `SELECT signer_state FROM node_versions WHERE node_id = ?`, p.GetNodeId()).Scan(&before)
		if _, err := a.tx.ExecContext(ctx, `UPDATE node_versions SET signer_state = ? WHERE node_id = ?`,
			p.GetSignerState(), p.GetNodeId()); err != nil {
			return err
		}
		// Release 0.33 (plan 41 §2.3): a signer that starts to refuse is a webhook event.
		if before == "" && p.GetSignerState() != "" {
			var networkID string
			if err := a.tx.QueryRowContext(ctx, `SELECT network_id FROM nodes WHERE id = ?`, p.GetNodeId()).Scan(&networkID); err != nil {
				return err
			}
			if err := webhookEvent(ctx, a, networkID, EventSignerRefused, a.hwm, p.GetNodeId(),
				WebhookObject{Type: "node", ID: p.GetNodeId(), Verified: true}); err != nil {
				return err
			}
		}
	}
	// Plan 57 step i: the protection of the wrapping key of the signer of the node.
	if on, err := gateOpen(ctx, a, featureKeyProtection); err != nil {
		return err
	} else if on {
		switch p.GetKeyProtection() {
		case "", "credential", "host", "file", "none":
		default:
			return reject("the key protection %q (credential, host, file or none)", p.GetKeyProtection())
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE node_versions SET key_protection = ? WHERE node_id = ?`,
			p.GetKeyProtection(), p.GetNodeId()); err != nil {
			return err
		}
	}
	return recordEnabled(ctx, a)
}

// checkDeviceKey checks a new signing key of a device (enrollment, key rotation): Ed25519 or P-256.
func checkDeviceKey(ctx context.Context, a *apply, key []byte) error {
	if err := sign.CheckDeviceKey(key); err != nil {
		return reject("signing key: %v", err)
	}
	return nil
}

// NodeFeatureState is a feature of this binary that is not a base feature: enabled (all active nodes reported it,
// or the ratchet recorded it), or the active nodes that lack it.
type NodeFeatureState struct {
	Name    string
	Enabled bool
	Lacking []string // "name (version)"
}

// NodeFeatureStates returns the features of this binary after the base (release 0.15.0), sorted. It reads only.
func NodeFeatureStates(ctx context.Context, db *sql.DB) ([]NodeFeatureState, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	a := &apply{tx: tx}
	var out []NodeFeatureState
	for _, f := range Features() {
		if baseFeatures[f] {
			continue
		}
		st := NodeFeatureState{Name: f}
		on, err := recorded(ctx, a, f)
		if err != nil {
			return nil, err
		}
		if !on {
			if st.Lacking, err = reportLack(ctx, a, f); err != nil {
				return nil, err
			}
		}
		st.Enabled = len(st.Lacking) == 0
		out = append(out, st)
	}
	return out, nil
}

// FeatureOn reports whether the feature f is enabled in the state (the node gate), for the code of a node outside
// the state machine (for example before it submits a newer command). It reads only.
func FeatureOn(ctx context.Context, db *sql.DB, f string) (bool, error) {
	if baseFeatures[f] {
		return true, nil
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	a := &apply{tx: tx}
	if on, err := recorded(ctx, a, f); err != nil || on {
		return on, err
	}
	lack, err := reportLack(ctx, a, f)
	return err == nil && len(lack) == 0, err
}

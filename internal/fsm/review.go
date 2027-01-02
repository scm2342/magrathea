package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// Risk is the risk class of a change set (plans/11, plans/19).
type Risk int

// Risk classes.
const (
	RiskLow Risk = iota + 1
	RiskMedium
	RiskHigh
	RiskCritical
)

func (r Risk) String() string {
	switch r {
	case RiskLow:
		return "low"
	case RiskMedium:
		return "medium"
	case RiskHigh:
		return "high"
	case RiskCritical:
		return "critical"
	}
	return "unknown"
}

// Thresholds of plans/19.
const (
	manyHosts       = 10 // added grants on this many hosts (or on more than half of the hosts): high
	manyRevocations = 5  // revocations in one change set: high
)

// Review is the result of the operations of a change set: the effects (plans/17) and the risk class.
type Review struct {
	Effects      *policy.Effects
	Risk         Risk
	BaseRevision uint64 // the revision that the review is based on (Preview)
	// Warnings for the reviewer (not in the effects hash): the notes on routes and exit nodes (plans/24, question
	// 102), and the warnings of the compiler that the change adds.
	Warnings []string
	// SecondOwner: the second approver must be an owner (the owner rule of plan 44 §3.2), not only an owner or an
	// admin. Set by Preview from the state before the change.
	SecondOwner bool
	// Needs is the requirement of the change set in words (plan 50), from the table before the change. Set by Preview.
	Needs string
	// Requirement is the same as a message (S-171).
	Requirement *raftv1.ApprovalRequirement
	// Guard: after the change a class of the approval requirements can not be met (plan 50 §5): only break-glass
	// applies the change set.
	Guard string
	// GatekeeperOwner: an owner must be the author or an approver (plan 79 §4.7, G-10), from the state before.
	GatekeeperOwner bool
	// OtherApprover: an approver who is not the author is necessary (an exemption of a device of the author, or a
	// restricted device of the author that leaves the scope of its gatekeeper; plan 79 §4.7, G-11, S-667).
	OtherApprover bool
}

// ownerOperation reports whether op has the approver role owner (plan 44 §3.2): the change set needs the approval
// of a second owner when the network has two or more active owners. A SetBackupPolicy has it when it makes the
// waiting time shorter (the state before the change).
func ownerOperation(ctx context.Context, a *apply, networkID string, op *raftv1.Operation) (bool, error) {
	switch v := op.GetOp().(type) {
	case *raftv1.Operation_SetBackupRecipients, *raftv1.Operation_SetBackupTarget, *raftv1.Operation_RemoveBackupTarget:
		return true, nil
	case *raftv1.Operation_SetBackupPolicy:
		return shorterWaiting(ctx, a, networkID, v.SetBackupPolicy)
	// S-149 (SR-2026-12-05b): the cancel of the recipients changes the active recipients; the cancel of a target does
	// not (each owner alone).
	case *raftv1.Operation_CancelBackupTarget:
		return v.CancelBackupTarget.GetId() == BackupRecipientsID, nil
	// Plan 47 §3.5, §6.1: only owners approve a debug grant (else one admin writes the limits and then uses them).
	case *raftv1.Operation_PutDocument:
		// Plan 60 §4 (question 506): a CA certificate for the trust stores of the users.
		if v.PutDocument.GetType() == consent.TypeDebugGrant || v.PutDocument.GetType() == consent.TypeReporting ||
			len(v.PutDocument.GetAttachments()) > 0 {
			return true, nil
		}
		// S-215 (SR-2026-12-09b): a required attestation without required is the attestation off; S-244
		// (SR-2026-12-10): a weaker one (a longer grace period, another period of a review).
		c := &changeSet{apply: a}
		return c.attestationOff(v.PutDocument) || c.documentWeaker(op), nil
	case *raftv1.Operation_RetireDocument:
		kind, err := documentKind(ctx, a.tx, v.RetireDocument.GetDocumentId())
		return kind == consent.KindGrant || kind == consent.KindAttestation, err
	case *raftv1.Operation_ConfirmAccessEntry, *raftv1.Operation_SetBackupKeyHolder: // plan 47 §7.2, §7.4
		return true, nil
	// Plan 47 §3.5: an attestation off is a decision of the owners (else an admin turns off a control of the governance).
	case *raftv1.Operation_SetDocumentRequired:
		if v.SetDocumentRequired.GetRequired() {
			c := &changeSet{apply: a}
			// Plan 65 §3.3, §6 (S-489): a required debug grant or reporting grant, only owners (as the grant itself).
			return c.documentWeaker(op) || c.ownersGrantDocument(v.SetDocumentRequired.GetDocumentId()), nil // S-244
		}
		kind, err := documentKind(ctx, a.tx, v.SetDocumentRequired.GetDocumentId())
		return kind == consent.KindAttestation, err
	case *raftv1.Operation_EnforceDocument: // S-489: "enforce now" of the debug grant or the reporting grant
		return (&changeSet{apply: a}).ownersGrantDocument(v.EnforceDocument.GetDocumentId()), nil
	// S-148: an owner and an admin must not make (or remove) an owner under four-eyes and then use the owner rule.
	// S-216 (SR-2026-12-09b): the roles that the user holds, also a pending or lapsed one (not only the roles that act).
	case *raftv1.Operation_CreateUser:
		return slices.Contains(v.CreateUser.GetRoles(), "owner"), nil
	case *raftv1.Operation_SetUserRoles:
		roles, err := heldRoles(ctx, a, v.SetUserRoles.GetUserId())
		return roles["owner"] != slices.Contains(v.SetUserRoles.GetRoles(), "owner"), err
	case *raftv1.Operation_SetUserState:
		roles, err := heldRoles(ctx, a, v.SetUserState.GetUserId())
		return roles["owner"], err
	case *raftv1.Operation_RemoveUser:
		roles, err := heldRoles(ctx, a, v.RemoveUser.GetUserId())
		return roles["owner"], err
	}
	return false, nil
}

// ownerRule reports whether the change set with ops needs a second owner (plan 44 §3.2, question 371): an operation
// with the approver role owner, the gate check/owner-approval, and two or more active owners in the state before
// the change. With one owner, four-eyes of plans/19 stays the floor.
func ownerRule(ctx context.Context, a *apply, networkID string, ops []*raftv1.Operation) (bool, error) {
	any := false
	for _, op := range ops {
		on, err := ownerOperation(ctx, a, networkID, op)
		if err != nil {
			return false, err
		}
		any = any || on
	}
	if !any {
		return false, nil
	}
	if open, err := gateOpen(ctx, a, featureOwnerApproval); err != nil || !open {
		return false, err
	}
	n, err := owners(ctx, a, networkID)
	return n >= 2, err
}

// compiled is the compiler model and output of the state at one moment.
type compiled struct {
	model *policy.Model
	out   *policy.Output
}

// compileState compiles the policy of the state with the canonical API port (statemodel.CanonicalAPIPort). A policy
// that does not parse compiles as an empty policy, as in the server (deny is the safe default).
func compileState(ctx context.Context, q statemodel.Querier, networkID string) (*compiled, error) {
	var zone string
	if err := q.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, networkID).Scan(&zone); err != nil {
		return nil, err
	}
	model, err := statemodel.Model(ctx, q, networkID, zone, statemodel.CanonicalAPIPort)
	if err != nil {
		return nil, err
	}
	text, err := statemodel.Policy(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	pol, err := policy.Parse(text)
	if err != nil {
		pol = &policy.Policy{}
	}
	out, err := policy.Compile(pol, model)
	if err != nil {
		return nil, err
	}
	return &compiled{model: model, out: out}, nil
}

// runOperations applies the operations of a change set in its transaction and returns the review: the effects
// (the compiled state before and after) and the risk class. The invariants and the policy are checked after all
// operations. ApplyChangeSet version 2 and Preview use it.
func (c *changeSet) runOperations(ctx context.Context, ops []*raftv1.Operation) (*Review, []*raftv1.Operation, bool, error) {
	before, err := compileState(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, nil, false, err
	}
	sourcesBefore, err := sourceGroups(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, nil, false, err
	}
	permitted, err := identitiesPermitted(ctx, c.tx, c.net.id) // ADR-0104 item 9: the identities with the option before
	if err != nil {
		return nil, nil, false, err
	}
	codes, err := c.codeWarnings(ctx, ops) // S-17: before the operations
	if err != nil {
		return nil, nil, false, err
	}
	if err := c.limitsBefore(ctx); err != nil { // plan 68 §4.4
		return nil, nil, false, err
	}
	// Plan 79 §4.4, §4.7: the causes of the gatekeepers and the owner rule of a gatekeeper, from the state before.
	gkOwner := gatekeeperOwnerNeeded(ctx, c.tx, c.net.id, ops, c.now)
	ownExempt := exemptsOwnDevice(ctx, c.tx, c.author, ops)
	gkBefore, err := c.gatekeeperBefore(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	destsBefore, err := destinationsInScopes(ctx, c.apply, c.net.id) // plan 79 §4.8 (G-14)
	if err != nil {
		return nil, nil, false, err
	}
	// The undo operations (rollback, plans/11): the inverse of each operation from the state before it.
	var undo []*raftv1.Operation
	reversible := true
	// S-261 (SR-2026-12-12): the rules of the documents compare an operation with the stored row, so the class of each
	// operation also comes from the state before it (after it, the row has the new values).
	before042, err := gateOpen(ctx, c.apply, featureFixes042)
	if err != nil {
		return nil, nil, false, err
	}
	riskBefore := RiskLow
	for i, op := range ops {
		inv, ok, err := c.inverse(ctx, op)
		if err != nil {
			return nil, nil, false, err
		}
		reversible = reversible && ok
		if ok {
			undo = append([]*raftv1.Operation{inv}, undo...)
		}
		if before042 {
			riskBefore = max(riskBefore, c.operationsRisk([]*raftv1.Operation{op}))
		}
		if err := c.operation(ctx, op); err != nil {
			if r := asRejection(err); r != nil {
				return nil, nil, false, reject("operation %d: %s", i, r.reason)
			}
			return nil, nil, false, err
		}
	}
	if err := checkInvariants(ctx, c.apply, c.net.id); err != nil {
		return nil, nil, false, err
	}
	if err := refuseDestinationsInScopes(ctx, c.apply, c.net.id, destsBefore); err != nil {
		return nil, nil, false, err
	}
	if err := c.limitsAfter(ctx, ops); err != nil { // plan 68 §4.4: the floors, the review, question 603
		return nil, nil, false, err
	}
	if c.policyChanged {
		if err := c.checkPolicy(ctx); err != nil {
			return nil, nil, false, err
		}
	}
	if c.policyChanged || c.k8sChanged { // release 0.47 (plan 56 §4): who reaches the Services of a cluster
		reach, err := k8sReachWarnings(ctx, c.tx, c.net.id)
		if err != nil {
			return nil, nil, false, err
		}
		c.extraWarnings = append(c.extraWarnings, reach...)
	}
	// Release 0.40 (plan 47 §5.2, §5.3): the generated documents for the state after the operations.
	generated, err := refreshGenerated(ctx, c.apply, c.net.id, c.now)
	if err != nil {
		return nil, nil, false, err
	}
	c.extraWarnings = append(c.extraWarnings, generated...)
	after, err := compileState(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, nil, false, err
	}
	if err := c.k8sIdentityReview(ctx, before, after, permitted); err != nil { // plan 66 §4: the limit and the review text
		return nil, nil, false, err
	}
	if err := c.identityLimitReview(ctx, before, after, permitted); err != nil { // ADR-0104 item 9
		return nil, nil, false, err
	}
	eff := policy.Diff(before.model, before.out, after.model, after.out)
	warnings, err := c.routeWarnings(ctx, ops)
	if err != nil {
		return nil, nil, false, err
	}
	sw, err := c.settingWarnings(ctx, ops, after)
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, sw...)
	kw, err := c.killSwitchWarnings(ctx, after) // S-551
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, kw...)
	rw, err := c.roleWarnings(ctx) // S-560
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, rw...)
	warnings = append(warnings, codes...)
	warnings = append(warnings, roleDeviceWarnings(ops)...)
	warnings = append(warnings, unmanagedWarnings(ops)...)
	warnings = append(warnings, wireGuardWarnings(ops)...)
	lost, err := unmanagedGroupLoss(ctx, c.tx, before.model, after.model)
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, lost...)
	bl, err := bridgeLoss(ctx, c.tx, c.net.id, before.model, after.model)
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, bl...)
	for _, w := range after.out.Warnings {
		if !slices.Contains(before.out.Warnings, w) {
			warnings = append(warnings, "policy "+w)
		}
	}
	gr, ownLeaves, gw, err := c.gatekeeperReview(ctx, gkBefore, ops)
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, gw...)
	if gkOwner {
		warnings = append(warnings, gatekeeperOwnerWarning)
	}
	if ownExempt {
		warnings = append(warnings, exemptOwnWarning)
	}
	risk := max(c.operationsRisk(ops), riskBefore, effectsRisk(eff, len(after.model.Hosts)), c.idleRisk, c.extraRisk, gr)
	warnings = append(warnings, c.idleWarnings...)
	warnings = append(warnings, c.extraWarnings...)
	lw, err := c.localOwnerWarnings(ctx, ops) // S-133
	if err != nil {
		return nil, nil, false, err
	}
	warnings = append(warnings, lw...)
	// F18 (question 151): a membership with a source group of the policy (before or after) and a join token for
	// another user are high.
	sources, err := sourceGroups(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, nil, false, err
	}
	for g := range sourcesBefore {
		sources[g] = true
	}
	risk = max(risk, membershipRisk(ops, sources, c.author))
	if nw := serverNodeGrants(eff, after.model); len(nw) > 0 {
		warnings = append(warnings, nw...)
		risk = max(risk, RiskHigh)
	}
	if c.document {
		dr, dw, err := c.deletionRisk(ctx, ops)
		if err != nil {
			return nil, nil, false, err
		}
		risk, warnings = max(risk, dr), append(warnings, dw...)
	}
	return &Review{Effects: eff, Risk: risk, Warnings: warnings, GatekeeperOwner: gkOwner, OtherApprover: ownExempt || ownLeaves}, undo,
		reversible, nil
}

// serverNodeGrants are the warnings for added grants on a server node (question 116): a server node has a CA key,
// thus each open port is a larger attack surface (ADR-0002). The API port is an invariant (08 G7), not a grant of
// the policy.
func serverNodeGrants(eff *policy.Effects, m *policy.Model) []string {
	api := strconv.Itoa(int(m.APIPort))
	nodes := map[string]string{}
	for _, h := range m.Hosts {
		if h.Server {
			nodes[h.ID] = h.Node
		}
	}
	var out []string
	for _, g := range eff.Added {
		name, ok := nodes[g.Host]
		if !ok || (g.Proto == policy.ProtoTCP && g.Port == api &&
			(g.Principal == "group:"+policy.GroupMember || g.Principal == "group:"+policy.GroupBootstrap)) {
			continue
		}
		if name == "" {
			name = g.Host
		}
		port := g.Proto
		if g.Port != "" {
			port += "/" + g.Port
		}
		out = append(out, fmt.Sprintf("server node %s (a CA host) accepts %s %s: a larger attack surface of the CA",
			name, g.Principal, port))
	}
	return out
}

// operationsRisk is the highest risk class of the operations (plans/19).
func (c *changeSet) operationsRisk(ops []*raftv1.Operation) Risk {
	risk := RiskLow
	revocations := 0
	for _, op := range ops {
		r := RiskMedium
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_RenameDevice, *raftv1.Operation_CreateGroup, *raftv1.Operation_RevokeToken,
			*raftv1.Operation_SetGroupDescription,
			*raftv1.Operation_SetPolicy: // SetPolicy: from the effects
			r = RiskLow
		case *raftv1.Operation_CreateToken:
			t := v.CreateToken
			switch {
			case t.GetKind() == "user" && t.GetUserId() == c.author && t.GetMaxUses() == 1:
				r = RiskLow
			case t.GetKind() == "profile" && t.GetApprovalMode() == "auto" && t.GetMaxUses() != 1:
				r = RiskHigh
			}
			if t.GetReplacesDeviceId() != "" {
				r = RiskHigh // the new device gets the name, the groups and the address of another (question 168)
			}
		case *raftv1.Operation_SetDeviceState:
			if v.SetDeviceState.GetState() == "revoked" {
				revocations++
			}
		case *raftv1.Operation_SetSetting:
			r = settingRisk(v.SetSetting)
		case *raftv1.Operation_SetNodeRelay:
			// on: the node carries the traffic of devices and sees who talks to whom; off: devices behind NAT
			// can lose their connection (ADR-0051).
			r = RiskMedium
			if v.SetNodeRelay.GetRelay() {
				r = RiskHigh
			}
		case *raftv1.Operation_SetBackupRecipients:
			r = RiskCritical // the holder of a recipient key can read the whole state (ADR-0046)
		case *raftv1.Operation_SetBackupTarget:
			// Question 373: a remote target is the way of an exfiltration (as the recipients); the spool stays on the nodes.
			r = RiskCritical
			if v.SetBackupTarget.GetTarget().GetKind() == TargetSpool {
				r = RiskHigh
			}
		case *raftv1.Operation_RemoveBackupTarget, *raftv1.Operation_SetBackupPolicy:
			r = RiskHigh // plan 44 §3.4, question 373
		case *raftv1.Operation_CancelBackupTarget:
			r = RiskMedium // a cancel only removes a risk (§3.3)
		case *raftv1.Operation_SetApprovalRequirements:
			r = RiskCritical // plan 50 §3, question 397: it changes the control itself
		case *raftv1.Operation_CancelApprovalLowering:
			r = RiskMedium // plan 50 §4: a cancel only removes a risk
		case *raftv1.Operation_RequestNodeKeys, *raftv1.Operation_ApproveNodeKeys:
			r = RiskHigh // new keys of a server node (ADR-0048)
		case *raftv1.Operation_ApproveCaRotation:
			r = RiskHigh // a new CA of a node: it signs certificates for the network (ADR-0047)
		case *raftv1.Operation_SetAuditRetention:
			if v.SetAuditRetention.GetRetentionMs() < DefaultAuditRetention.Milliseconds() {
				r = RiskHigh // a shorter history of the audit log (F22)
			}
		case *raftv1.Operation_SetUnmanagedClients:
			r = RiskCritical // an exception from the short-lived certificates (ADR-0036)
		case *raftv1.Operation_PutWireGuardBridge, *raftv1.Operation_DeleteWireGuardBridge:
			r = RiskCritical // a host that decrypts the traffic of peers; a deletion stops them (plan 58 §6)
		case *raftv1.Operation_SetWireGuardOffer:
			r = RiskHigh // users add devices without an agent (plan 58 §6)
			if f := v.SetWireGuardOffer; f.GetClear() {
				r = RiskMedium // the peers of the offer stop
			} else if f.GetGroups() == "inherit" || f.GetApproval() == "none" {
				r = RiskCritical // the access of the owners, or no approver (questions 494 and 498)
			}
		case *raftv1.Operation_AddWireGuardPeer, *raftv1.Operation_ApproveWireGuardPeer,
			*raftv1.Operation_RenewWireGuardPeer, *raftv1.Operation_RekeyWireGuardPeer,
			*raftv1.Operation_RekeyWireGuardBridge:
			r = RiskHigh // a device without an agent and with a long-lived key; a step-up (plan 58 §6)
		case *raftv1.Operation_RevokeWireGuardPeer:
			r = RiskLow
		case *raftv1.Operation_SetDeviceServices:
			r = RiskLow // off: the services stop
			if v.SetDeviceServices.GetMode() != ServicesOff {
				r = RiskCritical // hosts publish services (plan 61 §4.2)
			}
		case *raftv1.Operation_PutServiceOffer:
			r = RiskCritical // a right to put hosts into groups without a person (plan 61 §4.2)
			if v.PutServiceOffer.GetClear() {
				r = RiskMedium // the services of the offer stop
			}
		case *raftv1.Operation_PutService, *raftv1.Operation_ApproveService:
			r = RiskHigh // a host gets an identity in the groups of the service (plan 61 §4.1, §4.2)
		case *raftv1.Operation_RemoveService:
			r = RiskLow // as the revocation of a device
		case *raftv1.Operation_SetServiceReporting:
			r = RiskLow // the end of a request: the safe direction
			if v.SetServiceReporting.GetOn() {
				r = RiskHigh // plan 65 §3.5: a service device sends the classes of the grant
			}
		case *raftv1.Operation_SetWireGuardRanges:
			r = RiskCritical // the source addresses of the peers in the rules of each host (plan 58 §2)
		case *raftv1.Operation_SetWireGuardGate:
			r = RiskLow // off: no peers
			if v.SetWireGuardGate.GetMaxLifetimeMs() > 0 {
				r = RiskCritical // devices without an agent and with a long-lived key (plan 58 §6)
			}
		case *raftv1.Operation_SetNodeRouting:
			r = RiskLow // off: less forwarding on the CA hosts
			if v.SetNodeRouting.GetEnabled() {
				r = RiskCritical // ADR-0038 (question 120)
			}
		case *raftv1.Operation_SetAuthMethods, *raftv1.Operation_SetStepUpCritical, *raftv1.Operation_SetStepUpEachChange:
			r = RiskCritical // plans/13 (auth.methods), question 133
		case *raftv1.Operation_AddUnmanagedDevice, *raftv1.Operation_AuthorizeUnmanagedCertificate:
			r = RiskHigh
		case *raftv1.Operation_SetUserState:
			if v.SetUserState.GetState() == "disabled" || c.enableWithRole(v.SetUserState) {
				r = RiskHigh // S-282: the enable of a user with a role gives the role back, as the disable takes it
			}
		case *raftv1.Operation_RemoveUser:
			r = RiskHigh // as a disable; the removal also revokes the devices (question 176)
		case *raftv1.Operation_CreateUser:
			if len(v.CreateUser.GetRoles()) > 0 {
				r = RiskCritical
			}
		case *raftv1.Operation_SetUserRoles, *raftv1.Operation_AddNode, *raftv1.Operation_SetNodeRole,
			*raftv1.Operation_RemoveNode, *raftv1.Operation_SetNodeCredentials, *raftv1.Operation_SetConfigAgreement,
			*raftv1.Operation_SetEntitlements, *raftv1.Operation_SetCredentialNodes,
			*raftv1.Operation_SetNodeEndpoints, *raftv1.Operation_EnableDeviceFeature,
			*raftv1.Operation_SetRoot:
			r = RiskCritical // AddNode: the CA of the new node can sign any certificate (question 95)
		case *raftv1.Operation_SetDeviceFeatureSettings, *raftv1.Operation_HoldDeviceFeature, *raftv1.Operation_SetDeviceLifecycle:
			r = RiskHigh // the date when old devices drop out (question 174)
		case *raftv1.Operation_SetDebugSession:
			if v.SetDebugSession.GetUntilMs() > 0 {
				r = RiskMedium // the debuggers read the state, the logs and the metrics of the device (question 146)
			}
		case *raftv1.Operation_SetDebugAllowed:
			if v.SetDebugAllowed.GetAllowed() {
				r = RiskHigh
			}
		case *raftv1.Operation_PutIdp, *raftv1.Operation_RemoveIdp, *raftv1.Operation_SetUserIdp,
			*raftv1.Operation_SetIdentityRules, *raftv1.Operation_SetScimToken:
			r = RiskCritical // a new way to log in as a user; the rules give groups to future users (plan 32 §7.4)
		case *raftv1.Operation_SetWebhook:
			r = RiskHigh // the receiver gets the metadata of the events (ADR-0068); remove: also high (no alerts then)
		case *raftv1.Operation_SetManagedScopes:
			r = RiskCritical // plan 43 §7.1: also to remove a scope (a less strict rule)
		case *raftv1.Operation_CreateProposer:
			r = RiskCritical // plan 43 §6.6: a new principal that puts change sets into the queue of the admins
		case *raftv1.Operation_RevokeProposer:
			r = RiskLow // less access
		case *raftv1.Operation_CreateGatekeeper, *raftv1.Operation_RotateGatekeeperKey:
			r = RiskCritical // plan 79 §4.7: a principal that restricts devices without a human; a new key
		case *raftv1.Operation_SetGatekeeper:
			r = RiskCritical // plan 79 §4.7: by the effect (the state before the operation)
			if c.apply != nil && c.tx != nil && c.net != nil {
				r = setGatekeeperRisk(context.Background(), c.tx, c.net.id, v.SetGatekeeper)
			}
		case *raftv1.Operation_ResumeGatekeeper:
			r = RiskHigh // plan 79 §4.7: new causes, and the mode required starts again
		case *raftv1.Operation_PauseGatekeeper, *raftv1.Operation_RevokeGatekeeper:
			r = RiskHigh // question 663: high with an active cause or the mode required, else low
			id := op.GetPauseGatekeeper().GetGatekeeperId() + op.GetRevokeGatekeeper().GetGatekeeperId()
			if c.apply != nil && c.tx != nil {
				if on, err := gatekeeperActive(context.Background(), c.tx, id); err == nil && !on {
					r = RiskLow
				}
			}
		case *raftv1.Operation_ExemptDevice:
			r = RiskMedium // plan 79 §4.7: all gatekeeper causes of one device end for at most 7 days
			if v.ExemptDevice.GetEnd() {
				r = RiskLow
			}
		case *raftv1.Operation_DecideGatekeeperHold:
			r = RiskHigh // plan 79 §4.5: the held restrictions start
			if !v.DecideGatekeeperHold.GetApply() {
				r = RiskLow
			}
		case *raftv1.Operation_PutK8SCluster:
			r = RiskCritical // plan 56 §4: a new principal that makes devices without a person
		case *raftv1.Operation_RemoveK8SCluster:
			r = RiskHigh // plan 56 §4: it revokes all devices of the cluster
		case *raftv1.Operation_PutWorkloadClass, *raftv1.Operation_RemoveWorkloadClass:
			r = RiskCritical // plan 73 §12: a new principal that makes devices without a person; DR-10
		case *raftv1.Operation_CreateWorkloadToken:
			r = RiskHigh // plan 73 §12: a token with more uses is a long-lived secret
			if v.CreateWorkloadToken.GetMaxUses() == 1 {
				r = RiskMedium
			}
		case *raftv1.Operation_RevokeWorkloadToken:
			r = RiskLow
		case *raftv1.Operation_SetWorkloadClassState:
			r = RiskHigh // plan 73 §12: an active class enrolls instances again
			if v.SetWorkloadClassState.GetState() == workloadStateSuspend {
				r = RiskLow
			}
		case *raftv1.Operation_PublishService:
			r = RiskMedium // plan 56 §6: a proposal of a cluster, as PutDNSRecord
		case *raftv1.Operation_UnpublishService:
			r = RiskHigh // plan 56 §6: as the revocation of a device
		case *raftv1.Operation_PutDocument, *raftv1.Operation_RetireDocument: // plan 47 §3.5
			// Medium for a document that is not required; high when it is required, or was (a new version: all
			// accepters accept again; off or retired: the gate ends).
			var id interface{ GetDocumentId() string } = op.GetRetireDocument()
			if p := op.GetPutDocument(); p != nil {
				id = p
			}
			if c.documentGrant(op) || op.GetPutDocument().GetRequired() || c.documentRequired(id) ||
				len(op.GetPutDocument().GetAttachments()) > 0 {
				r = RiskHigh // a grant (plan 47 §3.5), a CA certificate (plan 60 §4): high, only owners approve
			}
			if rd := op.GetRetireDocument(); rd != nil && c.documentAttestation(rd.GetDocumentId()) {
				r = RiskCritical // plan 47 §3.5: an attestation off: critical, only owners
			}
			if c.attestationOff(op.GetPutDocument()) || c.documentWeaker(op) {
				r = RiskCritical // S-215: PutDocument without required on a required attestation is "off"; S-244: weaker
			}
			if p := op.GetPutDocument(); p.GetType() == consent.TypeDebugGrant && p.GetRequired() &&
				(c.apply == nil || c.tx == nil || !c.documentRequired(p)) {
				r = RiskCritical // S-489: required in PutDocument, as SetDocumentRequired on of a debug grant
			}
			if g := op.GetPutDocument().GetDebugGrant(); g.GetNoSessionEnd() || g.GetNoUserEnd() {
				r = RiskCritical // plan 65 §5 (question 559): a session without an end, or without the end by the user
			}
			if c.reportingWider(op.GetPutDocument()) {
				r = RiskCritical // plan 65 §3.3: a version of the reporting grant that is wider in one setting
			}
		case *raftv1.Operation_ConfirmAccessEntry:
			r = RiskHigh // plan 47 §7.2: high, only owners
		case *raftv1.Operation_SetBackupKeyHolder:
			r = RiskHigh // plan 47 §7.4: only owners
		case *raftv1.Operation_AttestBackupKey:
			r = RiskMedium // plan 47 §7.4: the holder, with the step-up
		case *raftv1.Operation_SetDocumentRequired:
			r = RiskHigh
			if !v.SetDocumentRequired.GetRequired() && c.documentAttestation(v.SetDocumentRequired.GetDocumentId()) ||
				c.documentWeaker(op) {
				r = RiskCritical // plan 47 §3.5: an attestation off: critical, only owners; S-244: weaker
			}
			if v.SetDocumentRequired.GetRequired() && c.debugGrantDocument(v.SetDocumentRequired.GetDocumentId()) {
				r = RiskCritical // plan 65 §6: the devices that do not accept the debug grant become restricted
			}
		case *raftv1.Operation_EnforceDocument:
			r = RiskCritical // the devices that wait become restricted at once (plan 47 §4.4)
		case *raftv1.Operation_SetRequestAccess:
			r = RiskLow // off: only fewer ways in
			if v.SetRequestAccess.GetOn() {
				r = RiskHigh // devices without a credential can ask for access (plan 32 §5.2)
			}
		case *raftv1.Operation_DecideAccessRequest:
			r = RiskLow // a denial
			if d := v.DecideAccessRequest; d.GetApprove() {
				r = RiskHigh // as an invitation (plan 32 §12.4)
				if len(d.GetNewUser().GetRoles()) > 0 {
					r = RiskCritical
				}
			}
		case *raftv1.Operation_SetOidcRoleDevice:
			r = RiskCritical // S-16: the limit of a new OIDC device of a user with a role (ADR-0057)
		case *raftv1.Operation_ConfirmOidcDevice:
			r = RiskHigh // S-16: the roles of the user count on the OIDC device
		case *raftv1.Operation_SetIdleLimit:
			r = RiskLow // shorter or inherit; a longer value than the layer above: c.idleRisk (plan 35)
		case *raftv1.Operation_SetDeviceLimit:
			r = RiskLow // fewer devices or inherit; more devices: c.extraRisk (plan 70 §10a)
		case *raftv1.Operation_SetPathReports:
			r = RiskLow // off, without a history: less data about the users
			if v.SetPathReports.GetOn() || v.SetPathReports.GetHistoryMs() > 0 {
				r = RiskHigh // who talks to whom (ADR-0056, question 222)
			}
		case *raftv1.Operation_SetEdgeAttachment:
			r = RiskHigh // the public pages, the OIDC redirect and SCIM of the network go through the edge (plan 32 §4.4)
		case *raftv1.Operation_DecideRuleMembership, *raftv1.Operation_SetGroupIdp, *raftv1.Operation_DecideScimHold:
			r = RiskHigh // a membership of a group (as SetGroupMembers with a source group: F18), plan 32 §11.6
		case *raftv1.Operation_SetPresence:
			r = RiskHigh // on: presence data of the people; off: less support (question 206)
		case *raftv1.Operation_SetVoterSettings, *raftv1.Operation_SetReplicaStaleness, *raftv1.Operation_SetTelemetryExport,
			*raftv1.Operation_PutRoute, *raftv1.Operation_DeleteRoute, *raftv1.Operation_PutExitNode,
			*raftv1.Operation_DeleteExitNode, *raftv1.Operation_SetExitOffer:
			// PutRoute, DeleteRoute: the networks that devices can reach, the groups of a site (question 103)
			r = RiskHigh // SetReplicaStaleness: off or longer lets stale nodes ignore revocations (08 G3)
			if onServerNode(op) {
				r = RiskCritical // a CA host forwards the traffic of other hosts (ADR-0038, question 122)
			}
		}
		risk = max(risk, r)
	}
	if revocations >= manyRevocations {
		risk = max(risk, RiskHigh)
	}
	return risk
}

// effectsRisk is the risk class of the effects (plans/19): no added grants: low; added grants on fewer than
// manyHosts hosts (the hosts of the added grants and the hosts with a changed certificate): medium; on manyHosts or
// more, or on more than half of the hosts: high.
func effectsRisk(e *policy.Effects, hosts int) Risk {
	if len(e.Added) == 0 {
		return RiskLow
	}
	affected := map[string]bool{}
	for _, g := range e.Added {
		affected[g.Host] = true
	}
	for _, h := range e.Certs {
		affected[h] = true
	}
	if len(affected) >= manyHosts || 2*len(affected) > hosts {
		return RiskHigh
	}
	return RiskMedium
}

// ErrPreview is the error of Preview when the FSM would reject the operations; errors.As gives the reason.
var ErrPreview = errors.New("fsm: the change set would be rejected")

// PreviewError is the rejection of Preview.
type PreviewError struct{ Reason string }

func (e *PreviewError) Error() string { return "rejected: " + e.Reason }
func (e *PreviewError) Unwrap() error { return ErrPreview }

// Preview calculates the review of operations by author at the current state, with the same code as
// ApplyChangeSet, in a transaction that it rolls back (plans/19). It changes nothing.
func Preview(ctx context.Context, db *sql.DB, author string, ops []*raftv1.Operation, nowMs int64) (*Review, error) {
	return preview(ctx, db, author, ops, nowMs, false)
}

// PreviewDocument is Preview for a change set of a network document (plan 43): the deletion rule of §5.1, and the
// devices of a group stay.
func PreviewDocument(ctx context.Context, db *sql.DB, author string, ops []*raftv1.Operation, nowMs int64) (*Review, error) {
	return preview(ctx, db, author, ops, nowMs, true)
}

func preview(ctx context.Context, db *sql.DB, author string, ops []*raftv1.Operation, nowMs int64, document bool) (*Review, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	a := &apply{tx: tx}
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return nil, err
	}
	proposer := ids.Valid(ids.Proposer, author) // plan 43 §6: the review of a change set of a proposer
	roles, err := authorRoles(ctx, a, &csInput{author: author, proposer: proposer})
	if err != nil {
		return nil, err
	}
	current, _, err := currentRevision(ctx, a, net.id)
	if err != nil {
		return nil, err
	}
	second, err := ownerRule(ctx, a, net.id, ops)
	if err != nil {
		return nil, err
	}
	table, err := ApprovalTable(ctx, a.tx, net.id) // plan 50: the requirements before the change
	if err != nil {
		return nil, err
	}
	guard, before, err := guardBefore(ctx, a, net.id, ops, table, false)
	if err != nil {
		return nil, err
	}
	// Plan 43 §7: a managed object type (a document plan has the types of its operations).
	pin := &csInput{net: net, cs: &raftv1.ChangeSet{Operations: ops}, author: author, proposer: proposer}
	if document {
		pin.doc = &netdoc.Document{}
		for _, op := range ops {
			if t := docType(op); t != "" && !slices.Contains(pin.cs.DocumentTypes, t) {
				pin.cs.DocumentTypes = append(pin.cs.DocumentTypes, t)
			}
		}
	}
	managed, err := managedViolation(ctx, a.tx, pin)
	if err != nil {
		return nil, err
	}
	c := &changeSet{apply: a, net: net, id: "preview", author: author, roles: roles, now: nowMs, revision: current + 1,
		document: document, proposer: proposer}
	rv, _, _, err := c.runOperations(ctx, ops)
	if err == nil && managed != "" {
		rv.Guard = managed
		rv.Warnings = append(rv.Warnings, managed)
	}
	if err == nil && guard {
		if gerr := guardAfter(ctx, a, net.id, ops, before); gerr != nil {
			r := asRejection(gerr)
			if r == nil {
				return nil, gerr
			}
			rv.Guard = r.reason
			rv.Warnings = append(rv.Warnings, r.reason+"; only break-glass with the offline root can apply this change")
		}
	}
	if r := asRejection(err); r != nil {
		return nil, &PreviewError{Reason: r.reason}
	}
	if err != nil {
		return nil, err
	}
	rv.BaseRevision = current
	rv.SecondOwner = second
	req := proto.Clone(tableRequirement(table, ops, rv.Risk)).(*raftv1.ApprovalRequirement)
	if second { // the owner rule (plan 44 §3.2) for its operations
		req.ApproverRole = ApproverOwner
		req.Approvers = max(req.GetApprovers(), 1)
	}
	rv.Needs, rv.Requirement = RequirementText(req), req
	if second {
		rv.Warnings = append(rv.Warnings, "this change needs the approval of a second owner (an admin can not approve it)")
	}
	return rv, nil
}

// onServerNode reports whether a PutRoute has a server node as a gateway, or a PutExitNode is on a server node
// (plan 27).
func onServerNode(op *raftv1.Operation) bool {
	if e := op.GetPutExitNode(); e != nil {
		return e.GetNodeId() != ""
	}
	for _, g := range op.GetPutRoute().GetGateways() {
		if g.GetNodeId() != "" {
			return true
		}
	}
	return false
}

// sourceGroups are the IDs of the groups that are a source (from) of a rule of the policy in the state.
func sourceGroups(ctx context.Context, q statemodel.Querier, networkID string) (map[string]bool, error) {
	text, err := statemodel.Policy(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	pol, err := policy.Parse(text)
	if err != nil {
		return out, nil // a policy that does not parse compiles as empty (compileState)
	}
	names := map[string]bool{}
	for _, r := range pol.Rules {
		for _, s := range r.From {
			if s.Kind == policy.KindGroup {
				names[s.Name] = true
			}
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT id, name FROM groups WHERE network_id = ? AND deleted_ms IS NULL`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if names[name] {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// membershipRisk is high for a membership operation with a source group (a member of it reaches the destinations
// of its rules), and for a join token for another user (the device of the token acts as that user).
func membershipRisk(ops []*raftv1.Operation, sources map[string]bool, author string) Risk {
	hasSource := func(ids []string) bool {
		for _, id := range ids {
			if sources[id] {
				return true
			}
		}
		return false
	}
	risk := RiskLow
	for _, op := range ops {
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_SetGroupMembers:
			if sources[v.SetGroupMembers.GetGroupId()] {
				risk = RiskHigh
			}
		case *raftv1.Operation_SetDeviceGroups:
			if hasSource(v.SetDeviceGroups.GetGroupIds()) {
				risk = RiskHigh
			}
		case *raftv1.Operation_SetNodeGroups:
			if hasSource(v.SetNodeGroups.GetGroupIds()) {
				risk = RiskHigh
			}
		case *raftv1.Operation_PutProfile:
			if hasSource(v.PutProfile.GetGroupIds()) {
				risk = RiskHigh
			}
		case *raftv1.Operation_CreateToken:
			if t := v.CreateToken; t.GetKind() == "user" && t.GetUserId() != author {
				risk = RiskHigh
			}
		}
	}
	return risk
}

// enableWithRole reports whether the operation enables a user that has a role (S-282, SR-2026-12-13): the disable
// needed four-eyes, so the enable needs it too. With the gate of release 0.43.
func (c *changeSet) enableWithRole(u *raftv1.SetUserState) bool {
	if u.GetState() != "active" || c.apply == nil || c.tx == nil {
		return false
	}
	ctx := context.Background()
	if open, err := gateOpen(ctx, c.apply, featureFixes043); err != nil || !open {
		return false
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM user_roles WHERE user_id = ?`, u.GetUserId()).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

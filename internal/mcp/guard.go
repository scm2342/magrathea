package mcp

import (
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/labels"
)

// guardRail is the reason why MCP does not propose the operation ("" if it may): the guard rails of MCP itself, the
// trust of the nodes and the root, the secrets, the debug mode on, the backups and the confirmations of a person
// (plan 55 §3, plan 22, plan 11, plan 44, plan 47). addPropose checks each operation of each proposal, also the
// operations that a tool copies (a rollback, a rebase).
func guardRail(op *raftv1.Operation) string {
	switch o := op.GetOp().(type) {
	case *raftv1.Operation_SetUserRoles:
		return "the roles of a user"
	case *raftv1.Operation_CreateUser:
		if len(o.CreateUser.GetRoles()) > 0 {
			return "a new user with a role"
		}
	case *raftv1.Operation_DecideAccessRequest:
		if len(o.DecideAccessRequest.GetNewUser().GetRoles()) > 0 {
			return "a new user with a role"
		}
	case *raftv1.Operation_SetAuthMethods, *raftv1.Operation_SetStepUpCritical, *raftv1.Operation_SetStepUpEachChange:
		return "the authentication"
	case *raftv1.Operation_SetApprovalRequirements, *raftv1.Operation_CancelApprovalLowering:
		return "the approval requirements"
	case *raftv1.Operation_SetIdentityRules, *raftv1.Operation_SetOidcRoleDevice:
		return "the identity rules and the roles of IdP devices"
	case *raftv1.Operation_SetRoot, *raftv1.Operation_AddNode, *raftv1.Operation_SetNodeRole,
		*raftv1.Operation_RemoveNode, *raftv1.Operation_SetNodeCredentials, *raftv1.Operation_SetCredentialNodes,
		*raftv1.Operation_SetConfigAgreement, *raftv1.Operation_SetEntitlements, *raftv1.Operation_SetNodeEndpoints,
		*raftv1.Operation_ApproveCaRotation, *raftv1.Operation_RequestNodeKeys, *raftv1.Operation_ApproveNodeKeys:
		return "the trust of the server nodes and of the root"
	case *raftv1.Operation_CreateToken:
		if o.CreateToken.GetReplacesDeviceId() != "" {
			return "a token that moves the identity of a device to a new key"
		}
	case *raftv1.Operation_SetWebhook:
		if !o.SetWebhook.GetRemove() {
			return "a webhook (its URL and secret are secrets)"
		}
	case *raftv1.Operation_AddWireGuardPeer:
		if o.AddWireGuardPeer.GetKeyByFrontend() {
			return "a WireGuard peer with a private key of the frontend (give the public key of the client)"
		}
	case *raftv1.Operation_RekeyWireGuardPeer:
		if o.RekeyWireGuardPeer.GetKeyByFrontend() {
			return "a WireGuard key of the frontend (give the public key of the client)"
		}
	case *raftv1.Operation_CreateProposer:
		return "a proposer (its token is a secret)"
	case *raftv1.Operation_CreateGatekeeper, *raftv1.Operation_RotateGatekeeperKey:
		return "a gatekeeper key (its token is a secret)"
	case *raftv1.Operation_PublishService:
		return "a publication of a Kubernetes Service (only the operator of its cluster proposes it)"
	case *raftv1.Operation_SetScimToken:
		if !o.SetScimToken.GetRemove() {
			return "a SCIM token (a secret)"
		}
	case *raftv1.Operation_SetDebugSession:
		if o.SetDebugSession.GetUntilMs() > 0 {
			return "a debug session on"
		}
	case *raftv1.Operation_SetServiceReporting:
		if o.SetServiceReporting.GetOn() {
			return "the request of the reports of a service device"
		}
	case *raftv1.Operation_SetDebugAllowed:
		if o.SetDebugAllowed.GetAllowed() {
			return "the debug mode on"
		}
	case *raftv1.Operation_SetBackupTarget, *raftv1.Operation_RemoveBackupTarget, *raftv1.Operation_CancelBackupTarget,
		*raftv1.Operation_SetBackupPolicy, *raftv1.Operation_SetBackupRecipients, *raftv1.Operation_SetBackupKeyHolder,
		*raftv1.Operation_AttestBackupKey:
		return "the backups"
	case *raftv1.Operation_ConfirmAccessEntry:
		return "the confirmation of an access review (a person does it)"
	case *raftv1.Operation_PutDocument:
		if o.PutDocument.GetDebugGrant().GetMcp() { // S-285: plan 11, a grant of MCP never permits MCP sessions
			return "a debug grant that permits MCP sessions"
		}
		if o.PutDocument.GetReporting().GetMcp() { // plan 65 §4 (R-13): as the debug grant
			return "a reporting grant that permits MCP sessions"
		}
	}
	return ""
}

// copiedGuardRail is guardRail for an operation that a tool copies from a change set or a revision (a rebase, a
// rollback): also a sealed client secret of an IdP, which only the CLI and the web GUI take (S-285). The tool
// propose_idp_put copies only the current secret of the state.
func copiedGuardRail(op *raftv1.Operation) string {
	if r := guardRail(op); r != "" {
		return r
	}
	for _, cl := range op.GetPutIdp().GetClients() {
		if len(cl.GetSealedSecret()) > 0 {
			return "a client secret of an IdP"
		}
	}
	return ""
}

// checkCopied refuses copied operations (a rebase, a rollback) with a guard rail.
func checkCopied(ops []*raftv1.Operation) error {
	for _, op := range ops {
		if r := copiedGuardRail(op); r != "" {
			return fmt.Errorf("MCP does not propose this change (a guard rail): %s; the user does it in "+
				labels.ApprovalPlace+" (refer to admin/mcp, What MCP does not propose)", r)
		}
	}
	return nil
}

// checkGuardRails refuses a proposal with an operation of a guard rail.
func checkGuardRails(ops []*raftv1.Operation) error {
	for _, op := range ops {
		if r := guardRail(op); r != "" {
			return fmt.Errorf("MCP does not propose this change (a guard rail): %s; the user does it in "+
				labels.ApprovalPlace+" (refer to admin/mcp, What MCP does not propose)", r)
		}
	}
	return nil
}

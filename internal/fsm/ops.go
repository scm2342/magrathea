package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Roles of the operations in Phase 1 (plans/11, plans/13; risk classes and four-eyes come in Phase 2):
//   - RBAC (roles of users, users with roles): owner.
//   - other administration: owner or admin.
//   - approval of a pending or quarantined device with the permissions of its owner: also approver.
//   - rename of a device: also the user that owns the device.
var (
	rolesRBAC     = []string{"owner"}
	rolesAdmin    = []string{"owner", "admin"}
	rolesApprover = []string{"owner", "admin", "approver"}
)

const (
	maxDescription = 1000
)

func (c *changeSet) require(roles []string, what string) error {
	for _, r := range roles {
		if c.roles[r] {
			return nil
		}
	}
	return reject("%s needs one of the roles %v", what, roles)
}

// operation applies one operation of the change set.
func (c *changeSet) operation(ctx context.Context, op *raftv1.Operation) error {
	if err := c.gateOp(ctx, op); err != nil {
		return err
	}
	switch o := op.GetOp().(type) {
	case *raftv1.Operation_AddNode:
		return c.addNode(ctx, o.AddNode)
	case *raftv1.Operation_SetNodeRole:
		return c.setNodeRole(ctx, o.SetNodeRole)
	case *raftv1.Operation_RemoveNode:
		return c.removeNode(ctx, o.RemoveNode)
	case *raftv1.Operation_SetNodeCredentials:
		return c.setNodeCredentials(ctx, o.SetNodeCredentials)
	case *raftv1.Operation_SetVoterSettings:
		return c.setVoterSettings(ctx, o.SetVoterSettings)
	case *raftv1.Operation_SetReplicaStaleness:
		return c.setReplicaStaleness(ctx, o.SetReplicaStaleness)
	case *raftv1.Operation_RolloutNow:
		return nil // settle reads it: no canary phase
	case *raftv1.Operation_ContinueRollout:
		return c.continueRollout(ctx, o.ContinueRollout)
	case *raftv1.Operation_SetTelemetryExport:
		return c.setTelemetryExport(ctx, o.SetTelemetryExport)
	case *raftv1.Operation_PutRoute:
		return c.putRoute(ctx, o.PutRoute)
	case *raftv1.Operation_DeleteRoute:
		return c.deleteRoute(ctx, o.DeleteRoute)
	case *raftv1.Operation_PutExitNode:
		return c.putExitNode(ctx, o.PutExitNode)
	case *raftv1.Operation_DeleteExitNode:
		return c.deleteExitNode(ctx, o.DeleteExitNode)
	case *raftv1.Operation_SetExitOffer:
		return c.setExitOffer(ctx, o.SetExitOffer)
	case *raftv1.Operation_SetSetting:
		return c.setSetting(ctx, o.SetSetting)
	case *raftv1.Operation_SetUnmanagedClients:
		return c.setUnmanagedClients(ctx, o.SetUnmanagedClients)
	case *raftv1.Operation_SetWireGuardRanges:
		return c.setWireGuardRanges(ctx, o.SetWireGuardRanges)
	case *raftv1.Operation_SetWireGuardGate:
		return c.setWireGuardGate(ctx, o.SetWireGuardGate)
	case *raftv1.Operation_PutWireGuardBridge:
		return c.putWireGuardBridge(ctx, o.PutWireGuardBridge)
	case *raftv1.Operation_DeleteWireGuardBridge:
		return c.deleteWireGuardBridge(ctx, o.DeleteWireGuardBridge)
	case *raftv1.Operation_SetWireGuardOffer:
		return c.setWireGuardOffer(ctx, o.SetWireGuardOffer)
	case *raftv1.Operation_SetDeviceServices:
		return c.setDeviceServices(ctx, o.SetDeviceServices)
	case *raftv1.Operation_PutServiceOffer:
		return c.putServiceOffer(ctx, o.PutServiceOffer)
	case *raftv1.Operation_PutService:
		return c.putService(ctx, o.PutService)
	case *raftv1.Operation_RemoveService:
		return c.removeService(ctx, o.RemoveService)
	case *raftv1.Operation_ApproveService:
		return c.approveService(ctx, o.ApproveService)
	case *raftv1.Operation_SetServiceReporting:
		return c.setServiceReporting(ctx, o.SetServiceReporting)
	case *raftv1.Operation_SetDeviceLimit: // release 0.57 (plan 70 §10a)
		return c.setDeviceLimit(ctx, o.SetDeviceLimit)
	case *raftv1.Operation_AddWireGuardPeer:
		return c.addWireGuardPeer(ctx, o.AddWireGuardPeer)
	case *raftv1.Operation_ApproveWireGuardPeer:
		return c.approveWireGuardPeer(ctx, o.ApproveWireGuardPeer)
	case *raftv1.Operation_RenewWireGuardPeer:
		return c.renewWireGuardPeer(ctx, o.RenewWireGuardPeer)
	case *raftv1.Operation_RekeyWireGuardPeer:
		return c.rekeyWireGuardPeer(ctx, o.RekeyWireGuardPeer)
	case *raftv1.Operation_RevokeWireGuardPeer:
		return c.revokeWireGuardPeer(ctx, o.RevokeWireGuardPeer)
	case *raftv1.Operation_RekeyWireGuardBridge:
		return c.rekeyWireGuardBridge(ctx, o.RekeyWireGuardBridge)
	case *raftv1.Operation_AddUnmanagedDevice:
		return c.addUnmanagedDevice(ctx, o.AddUnmanagedDevice)
	case *raftv1.Operation_AuthorizeUnmanagedCertificate:
		return c.authorizeUnmanagedCertificate(ctx, o.AuthorizeUnmanagedCertificate)
	case *raftv1.Operation_PutDnsRecord:
		return c.putDNSRecord(ctx, o.PutDnsRecord)
	case *raftv1.Operation_DeleteDnsRecord:
		return c.deleteDNSRecord(ctx, o.DeleteDnsRecord)
	case *raftv1.Operation_CreateUser:
		return c.createUser(ctx, o.CreateUser)
	case *raftv1.Operation_SetUserRoles:
		return c.setUserRoles(ctx, o.SetUserRoles)
	case *raftv1.Operation_SetUserState:
		return c.setUserState(ctx, o.SetUserState)
	case *raftv1.Operation_CreateGroup:
		return c.createGroup(ctx, o.CreateGroup)
	case *raftv1.Operation_DeleteGroup:
		return c.deleteGroup(ctx, o.DeleteGroup)
	case *raftv1.Operation_SetGroupMembers:
		return c.setGroupMembers(ctx, o.SetGroupMembers)
	case *raftv1.Operation_PutProfile:
		return c.putProfile(ctx, o.PutProfile)
	case *raftv1.Operation_SetPolicy:
		return c.setPolicy(ctx, o.SetPolicy)
	case *raftv1.Operation_CreateToken:
		return c.createToken(ctx, o.CreateToken)
	case *raftv1.Operation_RevokeToken:
		return c.revokeToken(ctx, o.RevokeToken)
	case *raftv1.Operation_ApproveDevice:
		return c.approveDevice(ctx, o.ApproveDevice)
	case *raftv1.Operation_SetDeviceGroups:
		return c.setDeviceGroups(ctx, o.SetDeviceGroups)
	case *raftv1.Operation_SetNodeGroups:
		return c.setNodeGroups(ctx, o.SetNodeGroups)
	case *raftv1.Operation_SetNodeStrictOutbound:
		return c.setNodeStrictOutbound(ctx, o.SetNodeStrictOutbound)
	case *raftv1.Operation_SetNodeRelay:
		return c.setNodeRelay(ctx, o.SetNodeRelay)
	case *raftv1.Operation_SetNodeEndpoints:
		return c.setNodeEndpoints(ctx, o.SetNodeEndpoints)
	case *raftv1.Operation_SetDeviceFeatureSettings:
		return c.setDeviceFeatureSettings(ctx, o.SetDeviceFeatureSettings)
	case *raftv1.Operation_HoldDeviceFeature:
		return c.holdDeviceFeature(ctx, o.HoldDeviceFeature)
	case *raftv1.Operation_EnableDeviceFeature:
		return c.enableDeviceFeature(ctx, o.EnableDeviceFeature)
	case *raftv1.Operation_SetDeviceLifecycle:
		return c.setDeviceLifecycle(ctx, o.SetDeviceLifecycle)
	case *raftv1.Operation_SetDebugSession:
		return c.setDebugSession(ctx, o.SetDebugSession)
	case *raftv1.Operation_SetDebugAllowed:
		return c.setDebugAllowed(ctx, o.SetDebugAllowed)
	case *raftv1.Operation_RemoveUser:
		return c.removeUser(ctx, o.RemoveUser)
	case *raftv1.Operation_SetNodeRouting:
		return c.setNodeRouting(ctx, o.SetNodeRouting)
	case *raftv1.Operation_SetAuthMethods:
		return c.setAuthMethods(ctx, o.SetAuthMethods)
	case *raftv1.Operation_SetStepUpCritical:
		return c.setStepUpCritical(ctx, o.SetStepUpCritical)
	case *raftv1.Operation_SetStepUpEachChange:
		return c.setStepUpEachChange(ctx, o.SetStepUpEachChange)
	case *raftv1.Operation_SetConfigAgreement:
		return c.setConfigAgreement(ctx, o.SetConfigAgreement)
	case *raftv1.Operation_SetEntitlements:
		return c.setEntitlements(ctx, o.SetEntitlements)
	case *raftv1.Operation_SetPresence:
		return c.setPresence(ctx, o.SetPresence)
	case *raftv1.Operation_PutIdp:
		return c.putIdp(ctx, o.PutIdp)
	case *raftv1.Operation_RemoveIdp:
		return c.removeIdp(ctx, o.RemoveIdp)
	case *raftv1.Operation_SetUserIdp:
		return c.setUserIdp(ctx, o.SetUserIdp)
	case *raftv1.Operation_SetIdentityRules:
		return c.setIdentityRules(ctx, o.SetIdentityRules)
	case *raftv1.Operation_DecideRuleMembership:
		return c.decideRuleMembership(ctx, o.DecideRuleMembership)
	case *raftv1.Operation_SetGroupIdp:
		return c.setGroupIdp(ctx, o.SetGroupIdp)
	case *raftv1.Operation_SetGroupDescription:
		return c.setGroupDescription(ctx, o.SetGroupDescription)
	case *raftv1.Operation_ConfirmAccessEntry: // release 0.40 (plan 47 §7.2)
		return c.confirmAccessEntry(ctx, o.ConfirmAccessEntry)
	case *raftv1.Operation_SetBackupKeyHolder: // release 0.40 (plan 47 §7.4)
		return c.setBackupKeyHolder(ctx, o.SetBackupKeyHolder)
	case *raftv1.Operation_AttestBackupKey:
		return c.attestBackupKey(ctx, o.AttestBackupKey)
	case *raftv1.Operation_CreateProposer: // release 0.40 (plan 43 §6.6)
		return c.createProposer(ctx, o.CreateProposer)
	case *raftv1.Operation_PutK8SCluster: // release 0.47 (plan 56 §4)
		return c.putK8sCluster(ctx, o.PutK8SCluster)
	case *raftv1.Operation_RemoveK8SCluster:
		return c.removeK8sCluster(ctx, o.RemoveK8SCluster)
	case *raftv1.Operation_PutWorkloadClass: // release 0.58 (plan 73 §12)
		return c.putWorkloadClass(ctx, o.PutWorkloadClass)
	case *raftv1.Operation_RemoveWorkloadClass:
		return c.removeWorkloadClass(ctx, o.RemoveWorkloadClass)
	case *raftv1.Operation_CreateWorkloadToken:
		return c.createWorkloadToken(ctx, o.CreateWorkloadToken)
	case *raftv1.Operation_RevokeWorkloadToken:
		return c.revokeWorkloadToken(ctx, o.RevokeWorkloadToken)
	case *raftv1.Operation_SetWorkloadClassState:
		return c.setWorkloadClassState(ctx, o.SetWorkloadClassState)
	case *raftv1.Operation_PublishService:
		return c.approvePublication(ctx, o.PublishService)
	case *raftv1.Operation_UnpublishService:
		return c.unpublishService(ctx, o.UnpublishService)
	case *raftv1.Operation_RevokeProposer:
		return c.revokeProposer(ctx, o.RevokeProposer)
	case *raftv1.Operation_CreateGatekeeper: // release 0.60 (plan 79 §4.7)
		return c.createGatekeeper(ctx, o.CreateGatekeeper)
	case *raftv1.Operation_SetGatekeeper:
		return c.setGatekeeper(ctx, o.SetGatekeeper)
	case *raftv1.Operation_RotateGatekeeperKey:
		return c.rotateGatekeeperKey(ctx, o.RotateGatekeeperKey)
	case *raftv1.Operation_PauseGatekeeper:
		return c.pauseGatekeeper(ctx, o.PauseGatekeeper)
	case *raftv1.Operation_ResumeGatekeeper:
		return c.resumeGatekeeper(ctx, o.ResumeGatekeeper)
	case *raftv1.Operation_RevokeGatekeeper:
		return c.revokeGatekeeper(ctx, o.RevokeGatekeeper)
	case *raftv1.Operation_ExemptDevice:
		return c.exemptDevice(ctx, o.ExemptDevice)
	case *raftv1.Operation_DecideGatekeeperHold:
		return c.decideGatekeeperHold(ctx, o.DecideGatekeeperHold)
	case *raftv1.Operation_SetManagedScopes:
		return c.setManagedScopes(ctx, o.SetManagedScopes)
	case *raftv1.Operation_SetEdgeAttachment:
		return c.setEdgeAttachment(ctx, o.SetEdgeAttachment)
	case *raftv1.Operation_SetRequestAccess:
		return c.setRequestAccess(ctx, o.SetRequestAccess)
	case *raftv1.Operation_SetWebhook:
		return c.setWebhook(ctx, o.SetWebhook)
	case *raftv1.Operation_PutDocument: // release 0.35 (plan 47)
		return c.putDocument(ctx, o.PutDocument)
	case *raftv1.Operation_SetDocumentRequired:
		return c.setDocumentRequired(ctx, o.SetDocumentRequired)
	case *raftv1.Operation_RetireDocument:
		return c.retireDocument(ctx, o.RetireDocument)
	case *raftv1.Operation_EnforceDocument:
		return c.enforceDocument(ctx, o.EnforceDocument)
	case *raftv1.Operation_SetOidcRoleDevice:
		return c.setOidcRoleDevice(ctx, o.SetOidcRoleDevice)
	case *raftv1.Operation_SetOidcLocalCredentials:
		return c.setOidcLocalCredentials(ctx, o.SetOidcLocalCredentials)
	case *raftv1.Operation_RemoveLocalCredentials:
		return c.removeLocalCredentials(ctx, o.RemoveLocalCredentials)
	case *raftv1.Operation_ConfirmOidcDevice:
		return c.confirmOidcDevice(ctx, o.ConfirmOidcDevice)
	case *raftv1.Operation_SetPathReports:
		return c.setPathReports(ctx, o.SetPathReports)
	case *raftv1.Operation_SetNetworkIdle:
		return c.setNetworkIdle(ctx, o.SetNetworkIdle)
	case *raftv1.Operation_SetIdleLimit:
		return c.setIdleLimit(ctx, o.SetIdleLimit)
	case *raftv1.Operation_ConfirmDevice:
		return c.confirmDevice(ctx, o.ConfirmDevice)
	case *raftv1.Operation_SetCredentialNodes:
		return c.setCredentialNodes(ctx, o.SetCredentialNodes)
	case *raftv1.Operation_DecideAccessRequest:
		return c.decideAccessRequest(ctx, o.DecideAccessRequest)
	case *raftv1.Operation_SetScimToken:
		return c.setScimToken(ctx, o.SetScimToken)
	case *raftv1.Operation_DecideScimHold:
		return c.decideScimHold(ctx, o.DecideScimHold)
	case *raftv1.Operation_SetBackupRecipients:
		return c.setBackupRecipients(ctx, o.SetBackupRecipients)
	case *raftv1.Operation_SetBackupTarget:
		return c.setBackupTarget(ctx, o.SetBackupTarget)
	case *raftv1.Operation_RemoveBackupTarget:
		return c.removeBackupTarget(ctx, o.RemoveBackupTarget)
	case *raftv1.Operation_CancelBackupTarget:
		return c.cancelBackupTarget(ctx, o.CancelBackupTarget)
	case *raftv1.Operation_SetBackupPolicy:
		return c.setBackupPolicy(ctx, o.SetBackupPolicy)
	case *raftv1.Operation_SetApprovalRequirements:
		return c.setApprovalRequirements(ctx, o.SetApprovalRequirements)
	case *raftv1.Operation_CancelApprovalLowering:
		return c.cancelApprovalLowering(ctx, o.CancelApprovalLowering)
	case *raftv1.Operation_RequestNodeKeys:
		return c.requestNodeKeys(ctx, o.RequestNodeKeys)
	case *raftv1.Operation_ApproveNodeKeys:
		return c.approveNodeKeys(ctx, o.ApproveNodeKeys)
	case *raftv1.Operation_ApproveCaRotation:
		return c.approveCARotation(ctx, o.ApproveCaRotation)
	case *raftv1.Operation_SetAuditRetention:
		return c.setAuditRetention(ctx, o.SetAuditRetention)
	case *raftv1.Operation_SetRoot:
		return c.setRoot(ctx, o.SetRoot)
	case *raftv1.Operation_SetDeviceState:
		return c.setDeviceState(ctx, o.SetDeviceState)
	case *raftv1.Operation_RenameDevice:
		return c.renameDevice(ctx, o.RenameDevice)
	}
	// gateOp stops the node at an enabled operation that this binary does not know.
	return fmt.Errorf("fsm: operation %T without a handler", op.GetOp())
}

func (c *changeSet) exec(ctx context.Context, q string, args ...any) error {
	_, err := c.tx.ExecContext(ctx, q, args...)
	return err
}

// exists reports whether a row matches the query. The query selects 1.
func (c *changeSet) exists(ctx context.Context, q string, args ...any) (bool, error) {
	var one int
	err := c.tx.QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (c *changeSet) mustExist(ctx context.Context, what, id, q string) error {
	ok, err := c.exists(ctx, q, id, c.net.id)
	if err != nil {
		return err
	}
	if !ok {
		return reject("%s %q does not exist", what, id)
	}
	return nil
}

const (
	qUser          = `SELECT 1 FROM users WHERE id = ? AND network_id = ?`
	qActiveUser    = `SELECT 1 FROM users WHERE id = ? AND network_id = ? AND state <> 'disabled'`
	qGroup         = `SELECT 1 FROM groups WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	qProfile       = `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	qLiveDevice    = `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`
	qUnrevokedTok  = `SELECT 1 FROM tokens WHERE id = ? AND network_id = ? AND revoked_ms IS NULL`
	qNameOfDevice  = `SELECT 1 FROM devices WHERE network_id = ?1 AND name = ?2 AND state <> 'revoked' AND id <> ?3`
	qNameOfGroup   = `SELECT 1 FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`
	qNameOfProfile = `SELECT 1 FROM profiles WHERE network_id = ? AND name = ? AND deleted_ms IS NULL AND id <> ?`
	qLoginOfUser   = `SELECT 1 FROM users WHERE network_id = ? AND login = ?`
)

// checkIDs checks that each ID exists (query q) and appears once.
func (c *changeSet) checkIDs(ctx context.Context, what string, list []string, q string) error {
	seen := map[string]bool{}
	for _, id := range list {
		if seen[id] {
			return reject("%s %q twice", what, id)
		}
		seen[id] = true
		if err := c.mustExist(ctx, what, id, q); err != nil {
			return err
		}
	}
	return nil
}

func (c *changeSet) createUser(ctx context.Context, o *raftv1.CreateUser) error {
	if err := c.require(rolesAdmin, "CreateUser"); err != nil {
		return err
	}
	if len(o.GetRoles()) > 0 {
		if err := c.require(rolesRBAC, "a user with roles"); err != nil {
			return err
		}
	}
	if err := checkUser(o); err != nil {
		return err
	}
	if err := c.gateRoles(ctx, o.GetRoles()); err != nil {
		return err
	}
	if err := c.reservedAny(ctx, "login", o.GetLogin()); err != nil {
		return err
	}
	if err := k8sLabelFree(ctx, c.tx, c.net.id, "login", o.GetLogin()); err != nil {
		return err
	}
	if taken, err := c.exists(ctx, qLoginOfUser, c.net.id, o.GetLogin()); err != nil || taken {
		if err != nil {
			return err
		}
		return reject("login %q is in use", o.GetLogin())
	}
	// Question 520: with the gate, also a removed login, and the names of devices, nodes and peers.
	if open, err := loginNamesOpen(ctx, c.apply); err != nil {
		return err
	} else if open {
		if err := hostNameFree(ctx, c.tx, c.net.id, nameLogin, o.GetLogin(), "", true); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `INSERT INTO users (id, network_id, login, display_name, email, kind, state, created_ms) VALUES (?, ?, ?, ?, ?, 'local', 'invited', ?)`, o.GetId(), c.net.id,
		o.GetLogin(), o.GetDisplayName(), nullString(o.GetEmail()), c.now); err != nil {
		return err
	}
	if err := c.insertRoles(ctx, o.GetId(), o.GetRoles()); err != nil {
		return err
	}
	return c.pendingRoles(ctx, o.GetId(), nil, o.GetRoles()) // plan 47 §7.1
}

func (c *changeSet) insertRoles(ctx context.Context, userID string, roles []string) error {
	for _, r := range roles {
		if err := c.exec(ctx, `INSERT INTO user_roles VALUES (?, ?)`, userID, r); err != nil {
			return err
		}
	}
	return nil
}

// mustBeUser checks a user of an operation after the gate check/fixes-0.34 (S-93): a removed user (a tombstone) is
// refused, and with active also a disabled one. Before the gate it does nothing (mustExist checks the user).
func (c *changeSet) mustBeUser(ctx context.Context, id string, active bool) error {
	fix, err := fixes034(ctx, c.apply)
	if err != nil || !fix {
		return err
	}
	var removed bool
	var state string
	if err := c.tx.QueryRowContext(ctx, `SELECT deleted_ms IS NOT NULL, state FROM users WHERE id = ? AND network_id = ?`,
		id, c.net.id).Scan(&removed, &state); err != nil {
		return err
	}
	switch {
	case removed:
		return reject("user %q is removed", id)
	case active && state == "disabled":
		return reject("user %q is disabled", id)
	}
	return nil
}

func (c *changeSet) setUserRoles(ctx context.Context, o *raftv1.SetUserRoles) error {
	if err := c.require(rolesRBAC, "SetUserRoles"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "user", o.GetUserId(), qUser); err != nil {
		return err
	}
	if err := c.mustBeUser(ctx, o.GetUserId(), false); err != nil {
		return err
	}
	if err := checkRoles(o.GetRoles()); err != nil {
		return err
	}
	if err := c.gateRoles(ctx, o.GetRoles()); err != nil {
		return err
	}
	old, err := column(ctx, c.tx, `SELECT role FROM user_roles WHERE user_id = ?`, o.GetUserId())
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM user_roles WHERE user_id = ?`, o.GetUserId()); err != nil {
		return err
	}
	if err := c.insertRoles(ctx, o.GetUserId(), o.GetRoles()); err != nil {
		return err
	}
	return c.pendingRoles(ctx, o.GetUserId(), old, o.GetRoles()) // plan 47 §7.1
}

func (c *changeSet) setUserState(ctx context.Context, o *raftv1.SetUserState) error {
	if err := c.require(rolesAdmin, "SetUserState"); err != nil {
		return err
	}
	if o.GetState() != "active" && o.GetState() != "disabled" {
		return reject("user state %q (active or disabled)", o.GetState())
	}
	if err := c.mustExist(ctx, "user", o.GetUserId(), qUser); err != nil {
		return err
	}
	if err := c.mustBeUser(ctx, o.GetUserId(), false); err != nil {
		return err
	}
	if isOwner, err := c.exists(ctx, `SELECT 1 FROM user_roles WHERE user_id = ? AND role = 'owner'`, o.GetUserId()); err != nil {
		return err
	} else if isOwner {
		if err := c.require(rolesRBAC, "a change of the state of an owner"); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `UPDATE users SET state = ? WHERE id = ?`, o.GetState(), o.GetUserId()); err != nil {
		return err
	}
	// F34: the devices of a disabled user are suspended (no operational certificate, their certificates on the
	// blocklist); the enable makes active again only the devices that the disable suspended.
	if o.GetState() == "disabled" {
		return c.exec(ctx, `UPDATE devices SET state = 'suspended', suspended_with_owner = 1
			WHERE owner_user_id = ? AND state = 'active'`, o.GetUserId())
	}
	// A lapsed OIDC user (plan 32 §2.4): the devices of the disable go back as lapsed; a login resumes them.
	to := "active"
	if lapsed, err := c.exists(ctx, `SELECT 1 FROM idp_proofs WHERE user_id = ? AND lapse_reason IS NOT NULL`,
		o.GetUserId()); err != nil {
		return err
	} else if lapsed {
		to = "lapsed"
	}
	return c.exec(ctx, `UPDATE devices SET state = ?, suspended_with_owner = 0, lapsed_with_owner = ?
		WHERE owner_user_id = ? AND state = 'suspended' AND suspended_with_owner = 1`, to, to == "lapsed", o.GetUserId())
}

// ownerDisabled reports whether the device belongs to a disabled user (F34).
func (c *changeSet) ownerDisabled(ctx context.Context, deviceID string) (bool, error) {
	return c.exists(ctx, `SELECT 1 FROM devices d JOIN users u ON u.id = d.owner_user_id
		WHERE d.id = ? AND u.state = 'disabled'`, deviceID)
}

// reservedAny refuses the name any (F19): Nebula reads the group any as each host, and a login is the name of a
// group too (u:<login>).
func (c *changeSet) reservedAny(ctx context.Context, what, name string) error {
	if name != "any" {
		return nil
	}
	return reject("%s any is reserved (Nebula reads the group any as each host)", what)
}

func (c *changeSet) createGroup(ctx context.Context, o *raftv1.CreateGroup) error {
	if err := c.require(rolesAdmin, "CreateGroup"); err != nil {
		return err
	}
	if !ids.Valid(ids.Group, o.GetId()) {
		return reject("group ID %q invalid", o.GetId())
	}
	// DNS label: the reserved prefixes mg: and u: (plans/15) can not match, because ':' is not permitted.
	if err := pki.CheckGroupName(o.GetName()); err != nil {
		return reject("group name %q: %v", o.GetName(), err)
	}
	if err := c.reservedAny(ctx, "group name", o.GetName()); err != nil {
		return err
	}
	if len(o.GetDescription()) > maxDescription {
		return reject("description too long")
	}
	if taken, err := c.exists(ctx, qNameOfGroup, c.net.id, o.GetName()); err != nil {
		return err
	} else if taken {
		return reject("group name %q is in use", o.GetName())
	}
	return c.exec(ctx, `INSERT INTO groups (id, network_id, name, description, created_ms) VALUES (?, ?, ?, ?, ?)`,
		o.GetId(), c.net.id, o.GetName(),
		o.GetDescription(), c.now)
}

// setGroupDescription changes the description of a group (operation 93, low; plan 43 §2.2).
func (c *changeSet) setGroupDescription(ctx context.Context, o *raftv1.SetGroupDescription) error {
	if err := c.require(rolesAdmin, "SetGroupDescription"); err != nil {
		return err
	}
	if len(o.GetDescription()) > maxDescription {
		return reject("description too long")
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM groups WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`,
		o.GetGroupId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("SetGroupDescription: no group %q", o.GetGroupId())
	}
	return c.exec(ctx, `UPDATE groups SET description = ? WHERE id = ?`, o.GetDescription(), o.GetGroupId())
}

func (c *changeSet) deleteGroup(ctx context.Context, o *raftv1.DeleteGroup) error {
	if err := c.require(rolesAdmin, "DeleteGroup"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "group", o.GetGroupId(), qGroup); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM user_groups WHERE group_id = ?`, `DELETE FROM device_groups WHERE group_id = ?`,
		`DELETE FROM profile_groups WHERE group_id = ?`, `DELETE FROM node_groups WHERE group_id = ?`,
		`DELETE FROM k8s_namespace_groups WHERE group_id = ?`,                        // plan 56: empty before its gate
		`DELETE FROM wireguard_offers WHERE target_kind = 'group' AND target_id = ?`, // plan 58: empty before its gate
		// plan 61: empty before its gate (the operations of the services need release 0.51 on all nodes)
		`DELETE FROM service_groups WHERE group_id = ?`, `DELETE FROM service_offer_groups WHERE group_id = ?`,
		`DELETE FROM service_offers WHERE target_kind = 'group' AND target_id = ?`} {
		if err := c.exec(ctx, q, o.GetGroupId()); err != nil {
			return err
		}
	}
	// S-196 (SR-2026-12-09): the exit offers and the settings of the group go with it (else no operation can remove
	// them, and the export of the network document fails). A node of an older release keeps them: the gate.
	if fixed, err := gateOpen(ctx, c.apply, featureFixes040); err != nil {
		return err
	} else if fixed {
		for _, q := range []string{`DELETE FROM exit_offers WHERE target_kind = 'group' AND target_id = ?`,
			`DELETE FROM settings WHERE layer = 'group' AND target_id = ?`} {
			if err := c.exec(ctx, q, o.GetGroupId()); err != nil {
				return err
			}
		}
	}
	return c.exec(ctx, `UPDATE groups SET deleted_ms = ? WHERE id = ?`, c.now, o.GetGroupId())
}

func (c *changeSet) setGroupMembers(ctx context.Context, o *raftv1.SetGroupMembers) error {
	if err := c.require(rolesAdmin, "SetGroupMembers"); err != nil {
		return err
	}
	g := o.GetGroupId()
	if err := c.mustExist(ctx, "group", g, qGroup); err != nil {
		return err
	}
	if err := c.checkIDs(ctx, "user", o.GetUserIds(), qUser); err != nil {
		return err
	}
	for _, u := range o.GetUserIds() {
		if err := c.mustBeUser(ctx, u, false); err != nil {
			return err
		}
	}
	if err := c.checkIDs(ctx, "device", o.GetDeviceIds(), qLiveDevice); err != nil {
		return err
	}
	// An IdP-managed group (release 0.21, plan 32 §7.5): the users come from the IdP; the admin sets the devices.
	idpManaged, err := c.exists(ctx, `SELECT 1 FROM groups WHERE id = ? AND idp_id IS NOT NULL`, g)
	if err != nil {
		return err
	}
	if idpManaged {
		current, err := column(ctx, c.tx, `SELECT user_id FROM user_groups WHERE group_id = ? ORDER BY user_id`, g)
		if err != nil {
			return err
		}
		if want := slices.Sorted(slices.Values(o.GetUserIds())); !slices.Equal(want, current) {
			return reject("group %s is IdP-managed: its users come from the IdP", g)
		}
	} else {
		if c.document { // plan 43 §5.1: a member that goes is a deletion
			current, err := column(ctx, c.tx, `SELECT user_id FROM user_groups WHERE group_id = ?`, g)
			if err != nil {
				return err
			}
			for _, u := range current {
				if !slices.Contains(o.GetUserIds(), u) {
					c.memberLosses++
				}
			}
		}
		if err := c.exec(ctx, `DELETE FROM user_groups WHERE group_id = ?`, g); err != nil {
			return err
		}
		// A membership of the rules that the admin removes goes from the rules too (the next login can give it again).
		if err := c.exec(ctx, `DELETE FROM rule_memberships WHERE group_id = ? AND state = 'member'`, g); err != nil {
			return err
		}
	}
	for _, u := range o.GetUserIds() {
		if idpManaged {
			break
		}
		if err := c.exec(ctx, `INSERT INTO user_groups VALUES (?, ?)`, u, g); err != nil {
			return err
		}
	}
	// A change set of a document (plan 43 §2.2): the document has only the users; the devices of the group stay (a
	// device that enrolls between the plan and the approval stays a member).
	if c.document {
		return nil
	}
	// S-335: the proxies of Kubernetes Services stay as their publications give them; a proxy in the list must be a
	// member already.
	proxies, err := column(ctx, c.tx, `SELECT device_id FROM device_groups WHERE group_id = ? AND device_id IN
		(SELECT device_id FROM k8s_proxies WHERE device_id IS NOT NULL)`, g)
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM device_groups WHERE group_id = ? AND device_id NOT IN (SELECT device_id FROM
		k8s_proxies WHERE device_id IS NOT NULL)`, g); err != nil {
		return err
	}
	for _, d := range o.GetDeviceIds() {
		if slices.Contains(proxies, d) {
			continue
		}
		if err := c.notProxyOrInstance(ctx, "SetGroupMembers", d); err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO device_groups VALUES (?, ?)`, d, g); err != nil {
			return err
		}
	}
	return nil
}

var profileFlags = map[string]bool{"lighthouse": true, "relay": true, "gateway": true}

func (c *changeSet) putProfile(ctx context.Context, o *raftv1.PutProfile) error {
	if err := c.require(rolesAdmin, "PutProfile"); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.Profile, o.GetId()):
		return reject("profile ID %q invalid", o.GetId())
	case !validName(o.GetName()):
		return reject("profile name %q is not a DNS label", o.GetName())
	case o.GetOutageBudgetMs() <= 0 || o.GetBootstrapLifetimeMs() <= 0:
		return reject("outage budget and bootstrap lifetime must be positive")
	case o.GetKeyRotationMs() < 0 || o.GetMaxReplicaStalenessMs() < 0:
		return reject("key rotation and replica staleness must not be negative")
	case !approvalModes[o.GetApprovalMode()]:
		return reject("approval mode %q unknown", o.GetApprovalMode())
	}
	flags := map[string]bool{}
	for _, f := range o.GetFlags() {
		if !profileFlags[f] || flags[f] {
			return reject("profile flag %q unknown or twice", f)
		}
		flags[f] = true
	}
	if err := c.checkIDs(ctx, "group", o.GetGroupIds(), qGroup); err != nil {
		return err
	}
	if taken, err := c.exists(ctx, qNameOfProfile, c.net.id, o.GetName(), o.GetId()); err != nil {
		return err
	} else if taken {
		return reject("profile name %q is in use", o.GetName())
	}
	var deleted sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT deleted_ms FROM profiles WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id).
		Scan(&deleted)
	isNew := errors.Is(err, sql.ErrNoRows)
	if err != nil && !isNew {
		return err
	}
	if deleted.Valid {
		return reject("profile %s is deleted", o.GetId())
	}
	// The debug permission (release 0.17, question 146): behind the gate (an older node ignores the field).
	if o.GetDebugPermitted() {
		if on, err := gateOpen(ctx, c.apply, featureDebugMode); err != nil {
			return err
		} else if !on {
			return reject("PutProfile: debug_permitted needs release 0.17 on all server nodes")
		}
	}
	vals := []any{o.GetName(), o.GetOutageBudgetMs(), o.GetBootstrapLifetimeMs(), o.GetApprovalMode(),
		flags["lighthouse"], flags["relay"], flags["gateway"], o.GetKeyRotationMs(), o.GetMaxReplicaStalenessMs(),
		o.GetStrictOutbound(), o.GetEnrollWithoutQuorum(), o.GetDebugPermitted()}
	if isNew {
		err = c.exec(ctx, `INSERT INTO profiles (id, network_id, name, outage_budget_ms, bootstrap_lifetime_ms,
			approval_mode, lighthouse, relay, gateway, key_rotation_ms, max_replica_staleness_ms, strict_outbound,
			enroll_without_quorum, debug_permitted, created_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			append(append([]any{o.GetId(), c.net.id}, vals...), c.now)...)
	} else {
		err = c.exec(ctx, `UPDATE profiles SET name = ?, outage_budget_ms = ?, bootstrap_lifetime_ms = ?,
			approval_mode = ?, lighthouse = ?, relay = ?, gateway = ?, key_rotation_ms = ?, max_replica_staleness_ms = ?,
			strict_outbound = ?, enroll_without_quorum = ?, debug_permitted = ? WHERE id = ?`, append(vals, o.GetId())...)
	}
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM profile_groups WHERE profile_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, g := range o.GetGroupIds() {
		if err := c.exec(ctx, `INSERT INTO profile_groups VALUES (?, ?)`, o.GetId(), g); err != nil {
			return err
		}
	}
	return nil
}

// setPolicy stores the policy text. The text is checked after all operations of the change set (checkPolicy), so
// that one change set can make a group and use it in the policy.
func (c *changeSet) setPolicy(ctx context.Context, o *raftv1.SetPolicy) error {
	if err := c.require(rolesAdmin, "SetPolicy"); err != nil {
		return err
	}
	if len(o.GetText()) > policy.MaxText {
		return reject("policy text longer than %d bytes", policy.MaxText)
	}
	c.policyChanged = true
	return c.exec(ctx, `UPDATE policies SET text = ?, revision = ? WHERE network_id = ?`, o.GetText(), c.revision, c.net.id)
}

func (c *changeSet) createToken(ctx context.Context, o *raftv1.CreateToken) error {
	// A token that replaces a revoked device (question 168): the kind and the owner of the old device.
	var replaced *replacedDevice
	if o.GetReplacesDeviceId() != "" {
		var err error
		if replaced, err = c.replacedDevice(ctx, o); err != nil {
			return err
		}
		o = proto.Clone(o).(*raftv1.CreateToken)
		o.Kind, o.UserId, o.ProfileId = replaced.kind, replaced.user, replaced.profile
	}
	// auto-restricted (release 0.17, question 145): behind its gate.
	restricted := o.GetApprovalMode() == "auto-restricted"
	if restricted {
		if on, err := gateOpen(ctx, c.apply, featureAutoRestricted); err != nil {
			return err
		} else if !on {
			return reject("approval mode auto-restricted: not all server nodes have release 0.17")
		}
	}
	// Without the role owner or admin: "add device" for the own user (question 85). An admin approves the device;
	// with devices.restricted_for_users, the device can be auto-restricted instead (question 145).
	if c.require(rolesAdmin, "CreateToken") != nil {
		forUsers, err := RestrictedForUsers(ctx, c.tx)
		if err != nil {
			return err
		}
		if o.GetKind() != "user" || o.GetUserId() != c.author || o.GetMaxUses() != 1 ||
			(o.GetApprovalMode() != "approval" && !(restricted && forUsers)) {
			return reject("CreateToken without the role owner or admin: only a single-use token for the own user in " +
				"the mode approval (or auto-restricted, when the network permits it)")
		}
	}
	switch {
	case !ids.Valid(ids.Token, o.GetId()):
		return reject("token ID %q invalid", o.GetId())
	case len(o.GetHash()) != 32:
		return reject("token hash: %d bytes, want 32", len(o.GetHash()))
	case o.GetExpiresMs() <= c.now:
		return reject("token expires before time_ms")
	}
	if _, ok := deviceStateOf[o.GetApprovalMode()]; !ok && !restricted {
		return reject("approval mode %q is not supported for tokens in this version", o.GetApprovalMode())
	}
	var userID, profileID any
	switch o.GetKind() {
	case "user":
		if o.GetProfileId() != "" {
			return reject("a user token has no profile")
		}
		if err := c.mustExist(ctx, "user", o.GetUserId(), qActiveUser); err != nil {
			return err
		}
		userID = o.GetUserId()
		if err := c.ownTokenRisk(ctx, o.GetUserId()); err != nil {
			return err
		}
	case "profile":
		if o.GetUserId() != "" {
			return reject("a profile token has no user")
		}
		if err := c.mustExist(ctx, "profile", o.GetProfileId(), qProfile); err != nil {
			return err
		}
		profileID = o.GetProfileId()
	default:
		return reject("token kind %q (user or profile)", o.GetKind())
	}
	// The proof key (F21): an enrollment needs a signature of it.
	if k := o.GetProofPubkey(); len(k) != 32 {
		return reject("the token proof key: %d bytes, want 32 (the Ed25519 key from the token value)", len(k))
	}
	proof := o.GetProofPubkey()
	// DR-4 of plan 73: never the hash of a class token (no gate: a class token exists only after the gate of op 121).
	if found, err := c.exists(ctx, `SELECT 1 FROM workload_tokens WHERE hash = ?`, o.GetHash()); err != nil {
		return err
	} else if found {
		return reject("CreateToken: the hash is the hash of a class token")
	}
	var host, replaces any
	var err error
	if replaced != nil {
		host, replaces = int64(replaced.host), o.GetReplacesDeviceId()
	} else if host, err = c.tokenAddress(ctx, o); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode, max_uses, uses,
		expires_ms, created_by, created_ms, revoked_ms, proof_pubkey, host_number, replaces_device_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, NULL, ?, ?, ?)`,
		o.GetId(), c.net.id, o.GetHash(), o.GetKind(), userID, profileID, o.GetApprovalMode(), o.GetMaxUses(),
		o.GetExpiresMs(), c.author, c.now, proof, host, replaces)
}

func (c *changeSet) revokeToken(ctx context.Context, o *raftv1.RevokeToken) error {
	if err := c.require(rolesAdmin, "RevokeToken"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "token that is not revoked", o.GetTokenId(), qUnrevokedTok); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE tokens SET revoked_ms = ? WHERE id = ?`, c.now, o.GetTokenId())
}

func (c *changeSet) deviceState(ctx context.Context, id string) (string, error) {
	var state string
	err := c.tx.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ? AND network_id = ?`, id, c.net.id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", reject("device %q does not exist", id)
	}
	return state, err
}

func (c *changeSet) setDeviceGroupRows(ctx context.Context, deviceID string, groups []string) error {
	if err := c.checkIDs(ctx, "group", groups, qGroup); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM device_groups WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	for _, g := range groups {
		if err := c.exec(ctx, `INSERT INTO device_groups VALUES (?, ?)`, deviceID, g); err != nil {
			return err
		}
	}
	return nil
}

// approveDevice makes a pending or quarantined device active. An approver gives the device the permissions of its
// owner. An owner or admin can also make a profile the owner of the device, and set its groups.
func (c *changeSet) approveDevice(ctx context.Context, o *raftv1.ApproveDevice) error {
	if o.GetProfileId() != "" || len(o.GetGroupIds()) > 0 {
		if err := c.require(rolesAdmin, "ApproveDevice with a profile or groups"); err != nil {
			return err
		}
	} else if err := c.require(rolesApprover, "ApproveDevice"); err != nil {
		return err
	}
	state, err := c.deviceState(ctx, o.GetDeviceId())
	if err != nil {
		return err
	}
	until, err := restrictedUntil(ctx, c.tx, o.GetDeviceId())
	if err != nil {
		return err
	}
	if state == "active" && until > 0 && o.GetProfileId() == "" && len(o.GetGroupIds()) == 0 {
		// The promotion of an auto-restricted device (plans/29): it gets the groups of its owner or profile.
		if err := c.approvalConfirms(ctx, o.GetDeviceId()); err != nil {
			return err
		}
		return c.exec(ctx, `UPDATE devices SET restricted_until_ms = NULL, state_since_ms = ? WHERE id = ?`, c.now,
			o.GetDeviceId())
	}
	if state != "pending" && state != "quarantined" {
		return reject("device %s is %s, not pending, quarantined or restricted", o.GetDeviceId(), state)
	}
	if err := c.checkApprovalCode(ctx, o); err != nil { // plan 47 §7.5
		return err
	}
	if dis, err := c.ownerDisabled(ctx, o.GetDeviceId()); err != nil {
		return err
	} else if dis && o.GetProfileId() == "" {
		return reject("the owner of device %s is disabled", o.GetDeviceId())
	}
	if p := o.GetProfileId(); p != "" {
		if err := c.mustExist(ctx, "profile", p, qProfile); err != nil {
			return err
		}
		if err := c.exec(ctx, `UPDATE devices SET owner_user_id = NULL, owner_profile_id = ? WHERE id = ?`,
			p, o.GetDeviceId()); err != nil {
			return err
		}
	}
	if len(o.GetGroupIds()) > 0 {
		if err := c.setDeviceGroupRows(ctx, o.GetDeviceId(), o.GetGroupIds()); err != nil {
			return err
		}
	}
	if err := c.approvalConfirms(ctx, o.GetDeviceId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE devices SET state = 'active', restricted_until_ms = NULL, state_since_ms = ? WHERE id = ?`,
		c.now, o.GetDeviceId())
}

// approvalConfirms records the approval of a device by an admin as its confirmation (S-25, gate check/fixes-0.30: the
// idle computation reads confirmed_ms, not state_since_ms).
func (c *changeSet) approvalConfirms(ctx context.Context, id string) error {
	if on, err := fixes030(ctx, c.apply); err != nil || !on {
		return err
	}
	return c.exec(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, ?) WHERE id = ?`, c.now, id)
}

func (c *changeSet) setDeviceGroups(ctx context.Context, o *raftv1.SetDeviceGroups) error {
	if err := c.require(rolesAdmin, "SetDeviceGroups"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "device", o.GetDeviceId(), qLiveDevice); err != nil {
		return err
	}
	if err := c.notProxyOrInstance(ctx, "SetDeviceGroups", o.GetDeviceId()); err != nil {
		return err
	}
	return c.setDeviceGroupRows(ctx, o.GetDeviceId(), o.GetGroupIds())
}

// notProxyOrInstance refuses the device of the proxy of a Kubernetes Service (S-335 of SR-2026-12-15) and an
// instance of a workload class (S-623): the publication or the class gives its name and its groups.
func (c *changeSet) notProxyOrInstance(ctx context.Context, op, device string) error {
	if ok, err := c.exists(ctx, `SELECT 1 FROM k8s_proxies WHERE device_id = ?`, device); err != nil {
		return err
	} else if ok {
		return reject("%s: the device %s is the proxy of a Kubernetes Service (its publication gives its name and its "+
			"groups)", op, device)
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM workload_instances WHERE device_id = ?`, device); err != nil {
		return err
	} else if ok {
		return reject("%s: the device %s is an instance of a workload class (the class gives its name and its groups)",
			op, device)
	}
	return nil
}

// setNodeGroups sets the groups of a server node (plan 26, ADR-0037); the node renews its certificate. The risk
// class comes from the effects; a grant on a node is high (review).
func (c *changeSet) setNodeGroups(ctx context.Context, o *raftv1.SetNodeGroups) error {
	if err := c.require(rolesAdmin, "SetNodeGroups"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, o.GetNodeId(),
		c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no active server node %q", o.GetNodeId())
	}
	if err := c.checkIDs(ctx, "group", o.GetGroupIds(), qGroup); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM node_groups WHERE node_id = ?`, o.GetNodeId()); err != nil {
		return err
	}
	for _, g := range o.GetGroupIds() {
		if err := c.exec(ctx, `INSERT INTO node_groups VALUES (?, ?)`, o.GetNodeId(), g); err != nil {
			return err
		}
	}
	return nil
}

// setNodeStrictOutbound turns the strict outbound rules of a server node on or off (plan 26, question 119). The risk
// class comes from the effects.
func (c *changeSet) setNodeStrictOutbound(ctx context.Context, o *raftv1.SetNodeStrictOutbound) error {
	if err := c.require(rolesAdmin, "SetNodeStrictOutbound"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, o.GetNodeId(),
		c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no active server node %q", o.GetNodeId())
	}
	return c.exec(ctx, `UPDATE nodes SET strict_outbound = ? WHERE id = ?`, o.GetStrict(), o.GetNodeId())
}

// setNodeRelay makes a server node a Nebula relay, or not (ADR-0051, question 166).
func (c *changeSet) setNodeRelay(ctx context.Context, o *raftv1.SetNodeRelay) error {
	if err := c.require(rolesAdmin, "SetNodeRelay"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, o.GetNodeId(),
		c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no active server node %q", o.GetNodeId())
	}
	return c.exec(ctx, `UPDATE nodes SET relay = ? WHERE id = ?`, o.GetRelay(), o.GetNodeId())
}

// setDeviceState suspends, reactivates or revokes a device. Pending and quarantined devices become active only
// through ApproveDevice. Revoked is final: the address is released and is free again after all known
// certificates of the device expired, plus the clock tolerance (plans/15).
func (c *changeSet) setDeviceState(ctx context.Context, o *raftv1.SetDeviceState) error {
	if err := c.require(rolesAdmin, "SetDeviceState"); err != nil {
		return err
	}
	return c.changeDeviceState(ctx, o)
}

// changeDeviceState is SetDeviceState without the check of the roles (the caller checked the right).
func (c *changeSet) changeDeviceState(ctx context.Context, o *raftv1.SetDeviceState) error {
	state, err := c.deviceState(ctx, o.GetDeviceId())
	if err != nil {
		return err
	}
	to := o.GetState()
	switch {
	case state == "revoked":
		return reject("device %s is revoked", o.GetDeviceId())
	case to == "active" && state != "suspended", to == "suspended" && state != "active":
		return reject("device %s: no change from %s to %s", o.GetDeviceId(), state, to)
	case to != "active" && to != "suspended" && to != "revoked":
		return reject("device state %q (active, suspended or revoked)", to)
	}
	if to == "active" {
		if dis, err := c.ownerDisabled(ctx, o.GetDeviceId()); err != nil {
			return err
		} else if dis {
			return reject("the owner of device %s is disabled: enable the user", o.GetDeviceId())
		}
	}
	// An explicit change of the admin: the device no longer follows the state of its owner.
	if err := c.exec(ctx, `UPDATE devices SET state = ?, suspended_with_owner = 0, lapsed_with_owner = 0, state_since_ms = ?
		WHERE id = ?`, to,
		c.now, o.GetDeviceId()); err != nil {
		return err
	}
	if to != "revoked" {
		return nil
	}
	if err := c.endHostServices(ctx, o.GetDeviceId()); err != nil { // S-443
		return err
	}
	if err := c.revokedInstance(ctx, o.GetDeviceId()); err != nil {
		return err
	}
	// Plan 73 DR-1: a revoked instance leaves its class (as revokeDeviceRows).
	if err := c.exec(ctx, `DELETE FROM workload_instances WHERE device_id = ?`, o.GetDeviceId()); err != nil {
		return err
	}
	var lastNotAfter int64
	if err := c.tx.QueryRowContext(ctx, `SELECT coalesce(max(not_after_ms), 0) FROM issued_certs WHERE device_id = ?`,
		o.GetDeviceId()).Scan(&lastNotAfter); err != nil {
		return err
	}
	reuse := max(lastNotAfter, c.now) + pki.ClockTolerance.Milliseconds()
	return c.exec(ctx, `UPDATE ip_allocations SET device_id = NULL, reuse_after_ms = ? WHERE device_id = ?`,
		reuse, o.GetDeviceId())
}

func (c *changeSet) renameDevice(ctx context.Context, o *raftv1.RenameDevice) error {
	own, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND owner_user_id = ?`, o.GetDeviceId(), c.author)
	if err != nil {
		return err
	}
	if !own {
		if err := c.require(rolesAdmin, "RenameDevice of a device of another owner"); err != nil {
			return err
		}
	}
	if err := c.mustExist(ctx, "device", o.GetDeviceId(), qLiveDevice); err != nil {
		return err
	}
	if err := c.notProxyOrInstance(ctx, "RenameDevice", o.GetDeviceId()); err != nil {
		return err
	}
	if err := c.notServiceHost(ctx, "RenameDevice", o.GetDeviceId()); err != nil {
		return err
	}
	if !validName(o.GetName()) {
		return reject("device name %q is not a DNS label", o.GetName())
	}
	if err := c.deviceNameFree(ctx, o.GetName(), o.GetDeviceId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE devices SET name = ? WHERE id = ?`, o.GetName(), o.GetDeviceId())
}

// applyRevokeDeviceLocal revokes a device with the statement of an owner or admin that a node collected without
// quorum (plans/07). Node-signed; the statement is signed by an active device of the user, who has an admin role
// now. A device that is revoked already: no change.
func applyRevokeDeviceLocal(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RevokeDeviceLocal{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RevokeDeviceLocal")
	}
	r := &raftv1.LocalRevocation{}
	if err := proto.Unmarshal(p.GetRevocation().GetBody(), r); err != nil || r.GetVersion() != 1 || r.GetTimeMs() <= 0 {
		return reject("malformed revocation")
	}
	if err := verifyUserSignature(ctx, a, net.id, r.GetUserId(), sign.PurposeRevokeLocal, p.GetRevocation()); err != nil {
		return err
	}
	roles, err := userRoles(ctx, a, r.GetUserId())
	if err != nil {
		return err
	}
	c := &changeSet{apply: a, net: net, author: r.GetUserId(), roles: roles, now: r.GetTimeMs()}
	state, err := c.deviceState(ctx, r.GetDeviceId())
	if err != nil {
		return err
	}
	if state == "revoked" {
		return nil
	}
	return c.setDeviceState(ctx, &raftv1.SetDeviceState{DeviceId: r.GetDeviceId(), State: "revoked"})
}

// qNameOfNode: an active server node has the name.
const qNameOfNode = `SELECT 1 FROM nodes WHERE network_id = ? AND name = ? AND state = 'active'`

// deviceNameFree rejects a device name that another device (not revoked) has, or, with the feature
// check/host-names, an active server node (plan 26: both can be <name>.<zone> in the DNS).
func (c *changeSet) deviceNameFree(ctx context.Context, name, deviceID string) error {
	return deviceNameFree(ctx, c.apply, c.net.id, name, deviceID)
}

// deviceNameFree is hostNameFree for the name of a device (plan 59 §4).
func deviceNameFree(ctx context.Context, a *apply, networkID, name, deviceID string) error {
	open, err := loginNamesOpen(ctx, a)
	if err != nil {
		return err
	}
	return hostNameFree(ctx, a.tx, networkID, nameDevice, name, deviceID, open)
}

package fsm

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/scm2342/magrathea/internal/joindesc"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// party is a user that acts through one device signing key.
type party struct {
	user   string
	key    sign.Signer
	device string
}

// adminNet is an initialized network where the owner enrolled one active device.
type adminNet struct {
	*testNet
	owner party
}

func newAdminNet(t testing.TB) *adminNet { t.Helper(); return newAdminNetWith(t, nil) }

func newAdminNetWith(t testing.TB, edit func(*fixture)) *adminNet {
	t.Helper()
	n := newNetWith(t, edit)
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	mustApply(t, n.apply(n.enroll("token value", "owner-laptop", func(p *raftv1.EnrollDevice) {
		p.SigningPubkey = key.Public().Key
		dev = p.DeviceId
	})))
	return &adminNet{testNet: n, owner: party{n.f.payload.GetOwner().GetId(), key, dev}}
}

// csBuild is one ApplyChangeSet. The hooks change it before the next layer is signed.
type csBuild struct {
	cs        *raftv1.ChangeSet
	author    party
	approvers []party
	editAppr  func(i int, a *raftv1.Approval)
	purpose   sign.Purpose // of the author signature
	timeMs    int64
	signer    string // envelope signer
}

func (n *adminNet) revision() uint64 {
	n.t.Helper()
	var r uint64
	if err := n.db.QueryRow(`SELECT max(number) FROM revisions`).Scan(&r); err != nil {
		n.t.Fatal(err)
	}
	return r
}

// changeSet returns a valid ApplyChangeSet of author with the operations, self-approved, on the current revision.
func (n *adminNet) changeSet(author party, ops []*raftv1.Operation, edit func(*csBuild)) []byte {
	t := n.t
	t.Helper()
	b := &csBuild{
		cs: &raftv1.ChangeSet{
			Version: 1, Id: newID(t, ids.ChangeSet, n.f.now), NetworkId: n.f.payload.GetNetworkId(),
			BaseRevision: n.revision(), Operations: ops, AuthorUserId: author.user,
			CreatedMs: n.now, ExpiresMs: n.now + 7*24*3600_000,
		},
		author: author, approvers: []party{author}, purpose: sign.PurposeChangeSet, timeMs: n.now, signer: author.user,
	}
	if edit != nil {
		edit(b)
	}
	scs, err := sign.SignMessage(b.purpose, b.cs, b.author.key)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(scs.GetBody())
	p := &raftv1.ApplyChangeSet{ChangeSet: scs, TimeMs: b.timeMs}
	for i, ap := range b.approvers {
		a := &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: b.cs.GetBaseRevision(),
			Decision: raftv1.Approval_DECISION_APPROVE, UserId: ap.user, TimeMs: b.timeMs}
		if b.editAppr != nil {
			b.editAppr(i, a)
		}
		sa, err := sign.SignMessage(sign.PurposeApproval, a, ap.key)
		if err != nil {
			t.Fatal(err)
		}
		p.Approvals = append(p.Approvals, sa)
	}
	payload, err := proto.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPLY_CHANGE_SET,
		Payload: payload, Signer: b.signer})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func ops(list ...any) []*raftv1.Operation {
	var out []*raftv1.Operation
	for _, o := range list {
		var op *raftv1.Operation
		switch v := o.(type) {
		case *raftv1.CreateUser:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateUser{CreateUser: v}}
		case *raftv1.SetUserRoles:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetUserRoles{SetUserRoles: v}}
		case *raftv1.SetUserState:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: v}}
		case *raftv1.CreateGroup:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: v}}
		case *raftv1.DeleteGroup:
			op = &raftv1.Operation{Op: &raftv1.Operation_DeleteGroup{DeleteGroup: v}}
		case *raftv1.SetGroupMembers:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: v}}
		case *raftv1.PutProfile:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutProfile{PutProfile: v}}
		case *raftv1.SetPolicy:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetPolicy{SetPolicy: v}}
		case *raftv1.CreateToken:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateToken{CreateToken: v}}
		case *raftv1.RevokeToken:
			op = &raftv1.Operation{Op: &raftv1.Operation_RevokeToken{RevokeToken: v}}
		case *raftv1.ApproveDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_ApproveDevice{ApproveDevice: v}}
		case *raftv1.SetDeviceGroups:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: v}}
		case *raftv1.SetDeviceState:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceState{SetDeviceState: v}}
		case *raftv1.RenameDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_RenameDevice{RenameDevice: v}}
		case *raftv1.PutDNSRecord:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: v}}
		case *raftv1.AddNode:
			op = &raftv1.Operation{Op: &raftv1.Operation_AddNode{AddNode: v}}
		case *raftv1.SetNodeRole:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeRole{SetNodeRole: v}}
		case *raftv1.RemoveNode:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveNode{RemoveNode: v}}
		case *raftv1.SetNodeCredentials:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeCredentials{SetNodeCredentials: v}}
		case *raftv1.SetVoterSettings:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetVoterSettings{SetVoterSettings: v}}
		case *raftv1.SetReplicaStaleness:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetReplicaStaleness{SetReplicaStaleness: v}}
		case *raftv1.RolloutNow:
			op = &raftv1.Operation{Op: &raftv1.Operation_RolloutNow{RolloutNow: v}}
		case *raftv1.ContinueRollout:
			op = &raftv1.Operation{Op: &raftv1.Operation_ContinueRollout{ContinueRollout: v}}
		case *raftv1.SetTelemetryExport:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetTelemetryExport{SetTelemetryExport: v}}
		case *raftv1.DeleteDNSRecord:
			op = &raftv1.Operation{Op: &raftv1.Operation_DeleteDnsRecord{DeleteDnsRecord: v}}
		case *raftv1.PutRoute:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: v}}
		case *raftv1.DeleteRoute:
			op = &raftv1.Operation{Op: &raftv1.Operation_DeleteRoute{DeleteRoute: v}}
		case *raftv1.PutExitNode:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: v}}
		case *raftv1.DeleteExitNode:
			op = &raftv1.Operation{Op: &raftv1.Operation_DeleteExitNode{DeleteExitNode: v}}
		case *raftv1.SetExitOffer:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: v}}
		case *raftv1.SetSetting:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetSetting{SetSetting: v}}
		case *raftv1.SetUnmanagedClients:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: v}}
		case *raftv1.AddUnmanagedDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: v}}
		case *raftv1.AuthorizeUnmanagedCertificate:
			op = &raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{AuthorizeUnmanagedCertificate: v}}
		case *raftv1.SetNodeGroups:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeGroups{SetNodeGroups: v}}
		case *raftv1.SetNodeRouting:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeRouting{SetNodeRouting: v}}
		case *raftv1.SetNodeStrictOutbound:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeStrictOutbound{SetNodeStrictOutbound: v}}
		case *raftv1.SetNodeEndpoints:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeEndpoints{SetNodeEndpoints: v}}
		case *raftv1.SetNodeRelay:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: v}}
		case *raftv1.SetDeviceFeatureSettings:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceFeatureSettings{SetDeviceFeatureSettings: v}}
		case *raftv1.HoldDeviceFeature:
			op = &raftv1.Operation{Op: &raftv1.Operation_HoldDeviceFeature{HoldDeviceFeature: v}}
		case *raftv1.SetDeviceLifecycle:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLifecycle{SetDeviceLifecycle: v}}
		case *raftv1.SetDebugSession:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDebugSession{SetDebugSession: v}}
		case *raftv1.RemoveUser:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveUser{RemoveUser: v}}
		case *raftv1.SetDebugAllowed:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDebugAllowed{SetDebugAllowed: v}}
		case *raftv1.SetPresence:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: v}}
		case *raftv1.PutIdp:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutIdp{PutIdp: v}}
		case *raftv1.RemoveIdp:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveIdp{RemoveIdp: v}}
		case *raftv1.SetUserIdp:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetUserIdp{SetUserIdp: v}}
		case *raftv1.SetIdentityRules:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetIdentityRules{SetIdentityRules: v}}
		case *raftv1.DecideRuleMembership:
			op = &raftv1.Operation{Op: &raftv1.Operation_DecideRuleMembership{DecideRuleMembership: v}}
		case *raftv1.SetGroupIdp:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetGroupIdp{SetGroupIdp: v}}
		case *raftv1.SetEdgeAttachment:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetEdgeAttachment{SetEdgeAttachment: v}}
		case *raftv1.DecideScimHold:
			op = &raftv1.Operation{Op: &raftv1.Operation_DecideScimHold{DecideScimHold: v}}
		case *raftv1.SetScimToken:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetScimToken{SetScimToken: v}}
		case *raftv1.SetRequestAccess:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetRequestAccess{SetRequestAccess: v}}
		case *raftv1.SetOidcRoleDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetOidcRoleDevice{SetOidcRoleDevice: v}}
		case *raftv1.ConfirmOidcDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_ConfirmOidcDevice{ConfirmOidcDevice: v}}
		case *raftv1.SetPathReports:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetPathReports{SetPathReports: v}}
		case *raftv1.DecideAccessRequest:
			op = &raftv1.Operation{Op: &raftv1.Operation_DecideAccessRequest{DecideAccessRequest: v}}
		case *raftv1.EnableDeviceFeature:
			op = &raftv1.Operation{Op: &raftv1.Operation_EnableDeviceFeature{EnableDeviceFeature: v}}
		case *raftv1.SetAuthMethods:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetAuthMethods{SetAuthMethods: v}}
		case *raftv1.SetStepUpCritical:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetStepUpCritical{SetStepUpCritical: v}}
		case *raftv1.SetStepUpEachChange:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetStepUpEachChange{SetStepUpEachChange: v}}
		case *raftv1.SetBackupRecipients:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetBackupRecipients{SetBackupRecipients: v}}
		case *raftv1.SetBackupTarget:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetBackupTarget{SetBackupTarget: v}}
		case *raftv1.RemoveBackupTarget:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveBackupTarget{RemoveBackupTarget: v}}
		case *raftv1.CancelBackupTarget:
			op = &raftv1.Operation{Op: &raftv1.Operation_CancelBackupTarget{CancelBackupTarget: v}}
		case *raftv1.SetBackupPolicy:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetBackupPolicy{SetBackupPolicy: v}}
		case *raftv1.RequestNodeKeys:
			op = &raftv1.Operation{Op: &raftv1.Operation_RequestNodeKeys{RequestNodeKeys: v}}
		case *raftv1.ApproveNodeKeys:
			op = &raftv1.Operation{Op: &raftv1.Operation_ApproveNodeKeys{ApproveNodeKeys: v}}
		case *raftv1.ApproveCARotation:
			op = &raftv1.Operation{Op: &raftv1.Operation_ApproveCaRotation{ApproveCaRotation: v}}
		case *raftv1.SetAuditRetention:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetAuditRetention{SetAuditRetention: v}}
		case *raftv1.SetConfigAgreement:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetConfigAgreement{SetConfigAgreement: v}}
		case *raftv1.SetEntitlements:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetEntitlements{SetEntitlements: v}}
		case *raftv1.SetRoot:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetRoot{SetRoot: v}}
		case *raftv1.SetCredentialNodes:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetCredentialNodes{SetCredentialNodes: v}}
		case *raftv1.SetNetworkIdle:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetNetworkIdle{SetNetworkIdle: v}}
		case *raftv1.SetIdleLimit:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetIdleLimit{SetIdleLimit: v}}
		case *raftv1.ConfirmDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_ConfirmDevice{ConfirmDevice: v}}
		case *raftv1.SetWebhook:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetWebhook{SetWebhook: v}}
		case *raftv1.PutDocument:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: v}}
		case *raftv1.SetDocumentRequired:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDocumentRequired{SetDocumentRequired: v}}
		case *raftv1.RetireDocument:
			op = &raftv1.Operation{Op: &raftv1.Operation_RetireDocument{RetireDocument: v}}
		case *raftv1.EnforceDocument:
			op = &raftv1.Operation{Op: &raftv1.Operation_EnforceDocument{EnforceDocument: v}}
		case *raftv1.SetOidcLocalCredentials:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetOidcLocalCredentials{SetOidcLocalCredentials: v}}
		case *raftv1.RemoveLocalCredentials:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveLocalCredentials{RemoveLocalCredentials: v}}
		case *raftv1.SetApprovalRequirements:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetApprovalRequirements{SetApprovalRequirements: v}}
		case *raftv1.CancelApprovalLowering:
			op = &raftv1.Operation{Op: &raftv1.Operation_CancelApprovalLowering{CancelApprovalLowering: v}}
		case *raftv1.SetGroupDescription:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetGroupDescription{SetGroupDescription: v}}
		case *raftv1.ConfirmAccessEntry:
			op = &raftv1.Operation{Op: &raftv1.Operation_ConfirmAccessEntry{ConfirmAccessEntry: v}}
		case *raftv1.SetBackupKeyHolder:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetBackupKeyHolder{SetBackupKeyHolder: v}}
		case *raftv1.AttestBackupKey:
			op = &raftv1.Operation{Op: &raftv1.Operation_AttestBackupKey{AttestBackupKey: v}}
		case *raftv1.CreateProposer:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: v}}
		case *raftv1.RevokeProposer:
			op = &raftv1.Operation{Op: &raftv1.Operation_RevokeProposer{RevokeProposer: v}}
		case *raftv1.SetManagedScopes:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetManagedScopes{SetManagedScopes: v}}
		case *raftv1.PutK8SCluster:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutK8SCluster{PutK8SCluster: v}}
		case *raftv1.RemoveK8SCluster:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveK8SCluster{RemoveK8SCluster: v}}
		case *raftv1.PutWorkloadClass:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutWorkloadClass{PutWorkloadClass: v}}
		case *raftv1.RemoveWorkloadClass:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveWorkloadClass{RemoveWorkloadClass: v}}
		case *raftv1.CreateWorkloadToken:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateWorkloadToken{CreateWorkloadToken: v}}
		case *raftv1.RevokeWorkloadToken:
			op = &raftv1.Operation{Op: &raftv1.Operation_RevokeWorkloadToken{RevokeWorkloadToken: v}}
		case *raftv1.SetWorkloadClassState:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetWorkloadClassState{SetWorkloadClassState: v}}
		case *raftv1.PublishService:
			op = &raftv1.Operation{Op: &raftv1.Operation_PublishService{PublishService: v}}
		case *raftv1.UnpublishService:
			op = &raftv1.Operation{Op: &raftv1.Operation_UnpublishService{UnpublishService: v}}
		case *raftv1.SetWireGuardRanges:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardRanges{SetWireGuardRanges: v}}
		case *raftv1.SetWireGuardGate:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardGate{SetWireGuardGate: v}}
		case *raftv1.PutWireGuardBridge:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: v}}
		case *raftv1.DeleteWireGuardBridge:
			op = &raftv1.Operation{Op: &raftv1.Operation_DeleteWireGuardBridge{DeleteWireGuardBridge: v}}
		case *raftv1.SetWireGuardOffer:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardOffer{SetWireGuardOffer: v}}
		case *raftv1.AddWireGuardPeer:
			op = &raftv1.Operation{Op: &raftv1.Operation_AddWireGuardPeer{AddWireGuardPeer: v}}
		case *raftv1.ApproveWireGuardPeer:
			op = &raftv1.Operation{Op: &raftv1.Operation_ApproveWireGuardPeer{ApproveWireGuardPeer: v}}
		case *raftv1.RenewWireGuardPeer:
			op = &raftv1.Operation{Op: &raftv1.Operation_RenewWireGuardPeer{RenewWireGuardPeer: v}}
		case *raftv1.RekeyWireGuardPeer:
			op = &raftv1.Operation{Op: &raftv1.Operation_RekeyWireGuardPeer{RekeyWireGuardPeer: v}}
		case *raftv1.RevokeWireGuardPeer:
			op = &raftv1.Operation{Op: &raftv1.Operation_RevokeWireGuardPeer{RevokeWireGuardPeer: v}}
		case *raftv1.RekeyWireGuardBridge:
			op = &raftv1.Operation{Op: &raftv1.Operation_RekeyWireGuardBridge{RekeyWireGuardBridge: v}}
		case *raftv1.SetDeviceServices:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: v}}
		case *raftv1.PutServiceOffer:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutServiceOffer{PutServiceOffer: v}}
		case *raftv1.PutService:
			op = &raftv1.Operation{Op: &raftv1.Operation_PutService{PutService: v}}
		case *raftv1.RemoveService:
			op = &raftv1.Operation{Op: &raftv1.Operation_RemoveService{RemoveService: v}}
		case *raftv1.ApproveService:
			op = &raftv1.Operation{Op: &raftv1.Operation_ApproveService{ApproveService: v}}
		case *raftv1.SetServiceReporting:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetServiceReporting{SetServiceReporting: v}}
		case *raftv1.SetDeviceLimit:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLimit{SetDeviceLimit: v}}
		case *raftv1.CreateGatekeeper:
			op = &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: v}}
		case *raftv1.SetGatekeeper:
			op = &raftv1.Operation{Op: &raftv1.Operation_SetGatekeeper{SetGatekeeper: v}}
		case *raftv1.RotateGatekeeperKey:
			op = &raftv1.Operation{Op: &raftv1.Operation_RotateGatekeeperKey{RotateGatekeeperKey: v}}
		case *raftv1.PauseGatekeeper:
			op = &raftv1.Operation{Op: &raftv1.Operation_PauseGatekeeper{PauseGatekeeper: v}}
		case *raftv1.ResumeGatekeeper:
			op = &raftv1.Operation{Op: &raftv1.Operation_ResumeGatekeeper{ResumeGatekeeper: v}}
		case *raftv1.RevokeGatekeeper:
			op = &raftv1.Operation{Op: &raftv1.Operation_RevokeGatekeeper{RevokeGatekeeper: v}}
		case *raftv1.ExemptDevice:
			op = &raftv1.Operation{Op: &raftv1.Operation_ExemptDevice{ExemptDevice: v}}
		case *raftv1.DecideGatekeeperHold:
			op = &raftv1.Operation{Op: &raftv1.Operation_DecideGatekeeperHold{DecideGatekeeperHold: v}}
		case *raftv1.Operation:
			op = v
		default:
			panic("unknown operation type")
		}
		out = append(out, op)
	}
	return out
}

func (n *adminNet) group(name string) *raftv1.CreateGroup {
	return &raftv1.CreateGroup{Id: newID(n.t, ids.Group, n.f.now), Name: name}
}

func (n *adminNet) profile(name string, groups ...string) *raftv1.PutProfile {
	return &raftv1.PutProfile{Id: newID(n.t, ids.Profile, n.f.now), Name: name, OutageBudgetMs: 3600_000,
		BootstrapLifetimeMs: 600_000, ApprovalMode: "auto", GroupIds: groups, Flags: []string{"relay"}}
}

func (n *adminNet) token(value, kind, owner, mode string, maxUses uint32) *raftv1.CreateToken {
	t := &raftv1.CreateToken{Id: newID(n.t, ids.Token, n.f.now), Hash: tokenHash(value), Kind: kind,
		ApprovalMode: mode, MaxUses: maxUses, ExpiresMs: n.now + 3600_000}
	if len(n.lackOf(featureTokenProof)) == 0 { // with the gate, each token has the proof key (F21)
		t.ProofPubkey = joindesc.TokenProofKey(value).Public().Key
	}
	if kind == "user" {
		t.UserId = owner
	} else {
		t.ProfileId = owner
	}
	return t
}

// addUser makes a user with roles (by the owner) and enrolls one active device for it.
func (n *adminNet) addUser(login string, roles ...string) party {
	t := n.t
	t.Helper()
	u := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: login, DisplayName: login, Roles: roles}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(u, n.token("t-"+login, "user", u.Id, "auto", 1)), nil)))
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	mustApply(t, n.apply(n.enroll("t-"+login, login+"-pc", func(p *raftv1.EnrollDevice) {
		p.SigningPubkey = key.Public().Key
		dev = p.DeviceId
	})))
	return party{u.Id, key, dev}
}

func TestChangeSetApplied(t *testing.T) {
	n := newAdminNet(t)
	g := n.group("developers")
	prf := n.profile("build", g.Id)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		g,
		&raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{n.owner.user}, DeviceIds: []string{n.owner.device}},
		prf,
		n.token("build token", "profile", prf.Id, "holding", 0),
		&raftv1.SetPolicy{Text: "allow from group:developers to any tcp/22\n"},
	), nil)))
	for table, want := range map[string]int{"groups": 1, "user_groups": 1, "device_groups": 1, "profiles": 1,
		"profile_groups": 1, "tokens": 2, "change_sets": 1, "change_set_approvals": 1, "revisions": 2} {
		if got := count(t, n.db, table); got != want {
			t.Errorf("%s: %d rows, want %d", table, got, want)
		}
	}
	var prev, hash, rev0 []byte
	var polRev int
	if err := n.db.QueryRow(`SELECT prev_hash, hash FROM revisions WHERE number = 1`).Scan(&prev, &hash); err != nil {
		t.Fatal(err)
	}
	if err := n.db.QueryRow(`SELECT hash FROM revisions WHERE number = 0`).Scan(&rev0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prev, rev0) || len(hash) != 32 {
		t.Error("revision 1 is not chained to revision 0")
	}
	if err := n.db.QueryRow(`SELECT revision FROM policies`).Scan(&polRev); err != nil || polRev != 1 {
		t.Errorf("policy revision %d, %v", polRev, err)
	}
	// The profile token made by the change set enrolls a quarantined device of the profile.
	mustApply(t, n.apply(n.enroll("build token", "build-1", nil)))
	if s, _, _, _ := n.device("build-1"); s != "quarantined" {
		t.Errorf("state %s", s)
	}
	// The next change set chains to revision 1.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.group("ops")), nil)))
	var prev2 []byte
	if err := n.db.QueryRow(`SELECT prev_hash FROM revisions WHERE number = 2`).Scan(&prev2); err != nil ||
		!bytes.Equal(prev2, hash) {
		t.Error("revision 2 is not chained to revision 1")
	}
}

func TestChangeSetRejections(t *testing.T) {
	stranger, _, _ := sign.GenerateEd25519()
	cases := map[string]struct {
		edit  func(n *adminNet, b *csBuild)
		setup func(n *adminNet)
		want  string
	}{
		"stale base": {
			setup: func(n *adminNet) { mustApply(n.t, n.apply(n.changeSet(n.owner, ops(n.group("x")), nil))) },
			edit:  func(n *adminNet, b *csBuild) { b.cs.BaseRevision = 0 },
			want:  "rebase",
		},
		"future base":          {edit: func(n *adminNet, b *csBuild) { b.cs.BaseRevision = 5 }, want: "rebase"},
		"author key unknown":   {edit: func(n *adminNet, b *csBuild) { b.author.key = stranger }, want: "no active device of user"},
		"author signs request": {edit: func(n *adminNet, b *csBuild) { b.purpose = sign.PurposeRequest }, want: "no active device of user"},
		"envelope signer":      {edit: func(n *adminNet, b *csBuild) { b.signer = "usr_x" }, want: "not the author"},
		// A node signature never authorizes a change set (ADR-0027 item 1).
		"signed by the node key": {edit: func(n *adminNet, b *csBuild) { b.author.key = n.f.node }, want: "no active device of user"},
		"node as author": {
			edit: func(n *adminNet, b *csBuild) {
				node := n.f.manifest.GetNodes()[0].GetId()
				b.cs.AuthorUserId, b.signer, b.author = node, node, party{user: node, key: n.f.node}
				b.approvers = []party{b.author}
			},
			want: "unknown user",
		},
		"no approval": {edit: func(n *adminNet, b *csBuild) { b.approvers = nil }, want: "did not approve"},
		"approval twice": {
			edit: func(n *adminNet, b *csBuild) { b.approvers = []party{b.author, b.author} }, want: "approved twice",
		},
		"approval of other hash": {
			edit: func(n *adminNet, b *csBuild) {
				b.editAppr = func(_ int, a *raftv1.Approval) { a.ChangeSetHash = bytes.Repeat([]byte{1}, 32) }
			},
			want: "another change set",
		},
		"approval of other base": {
			edit: func(n *adminNet, b *csBuild) { b.editAppr = func(_ int, a *raftv1.Approval) { a.BaseRevision++ } },
			want: "another change set",
		},
		"approval is reject": {
			edit: func(n *adminNet, b *csBuild) {
				b.editAppr = func(_ int, a *raftv1.Approval) { a.Decision = raftv1.Approval_DECISION_REJECT }
			},
			want: "not approve",
		},
		"approval by stranger key": {
			edit: func(n *adminNet, b *csBuild) { b.approvers = []party{{n.owner.user, stranger, ""}} },
			want: "approval 0: no active device",
		},
		"author device suspended": {
			setup: func(n *adminNet) { n.exec(`UPDATE devices SET state = 'suspended'`) },
			want:  "no active device",
		},
		"author disabled": {
			setup: func(n *adminNet) { n.exec(`UPDATE users SET state = 'disabled'`) },
			want:  "disabled",
		},
		"expired":      {edit: func(n *adminNet, b *csBuild) { b.cs.ExpiresMs = b.timeMs }, want: "expired"},
		"from future":  {edit: func(n *adminNet, b *csBuild) { b.cs.CreatedMs = b.timeMs + 6*60_000 }, want: "not yet created"},
		"no time":      {edit: func(n *adminNet, b *csBuild) { b.timeMs = 0 }, want: "time_ms"},
		"other net":    {edit: func(n *adminNet, b *csBuild) { b.cs.NetworkId = newID(n.t, ids.Network, n.f.now) }, want: "network"},
		"body version": {edit: func(n *adminNet, b *csBuild) { b.cs.Version = 2 }, want: "body version"},
		"no ops":       {edit: func(n *adminNet, b *csBuild) { b.cs.Operations = nil }, want: "0 operations"},
		"empty op": {
			edit: func(n *adminNet, b *csBuild) { b.cs.Operations = append(b.cs.Operations, &raftv1.Operation{}) },
			want: "operation 1: operation without exactly one field",
		},
		"second op fails (atomic)": {
			edit: func(n *adminNet, b *csBuild) {
				b.cs.Operations = append(b.cs.Operations, ops(&raftv1.DeleteGroup{GroupId: "grp_x"})...)
			},
			want: "operation 1: group",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n := newAdminNet(t)
			if c.setup != nil {
				c.setup(n)
			}
			before := dumpWithout(t, n.db, "command_rejections", "fsm_state")
			data := n.changeSet(n.owner, ops(n.group("new-group")), func(b *csBuild) {
				if c.edit != nil {
					c.edit(n, b)
				}
			})
			wantReject(t, n.apply(data), c.want)
			if dumpWithout(t, n.db, "command_rejections", "fsm_state") != before {
				t.Error("rejected change set changed the state")
			}
		})
	}
}

// TestClockDifference: the clock of the author's device can be ahead of the leader (within the permitted clock
// difference of plans/16); found by the VM test e2e-basic.
func TestClockDifference(t *testing.T) {
	n := newAdminNet(t)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.group("x")), func(b *csBuild) { b.cs.CreatedMs = b.timeMs + 1000 })))
}

func TestChangeSetReplay(t *testing.T) {
	n := newAdminNet(t)
	data := n.changeSet(n.owner, ops(n.group("x")), nil)
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(data), "rebase")
	// The same change set ID on the current base: also refused.
	var id string
	if err := n.db.QueryRow(`SELECT id FROM change_sets`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	again := n.changeSet(n.owner, ops(n.group("y")), func(b *csBuild) { b.cs.Id = id })
	wantReject(t, n.apply(again), "constraint")
}

func TestRoles(t *testing.T) {
	n := newAdminNet(t)
	admin := n.addUser("ann", "admin")
	appr := n.addUser("abe", "approver")
	plain := n.addUser("pat")

	// admin: administration yes, RBAC no.
	mustApply(t, n.apply(n.changeSet(admin, ops(n.group("by-admin")), nil)))
	newUser := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "x", DisplayName: "X", Roles: []string{"admin"}}
	wantReject(t, n.apply(n.changeSet(admin, ops(newUser), nil)), "roles [owner]")
	wantReject(t, n.apply(n.changeSet(admin, ops(&raftv1.SetUserRoles{UserId: plain.user, Roles: []string{"admin"}}), nil)), "roles [owner]")
	wantReject(t, n.apply(n.changeSet(admin, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "disabled"}), nil)), "owner")
	mustApply(t, n.apply(n.changeSet(admin, ops(&raftv1.SetUserState{UserId: plain.user, State: "disabled"}), nil)))
	mustApply(t, n.apply(n.changeSet(admin, ops(&raftv1.SetUserState{UserId: plain.user, State: "active"}), nil)))

	// approver: only plain approval of a pending device.
	n.addProfileToken("ask", "approval", 0)
	mustApply(t, n.apply(n.enroll("ask", "kiosk", nil)))
	var kiosk string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'kiosk'`).Scan(&kiosk); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.changeSet(appr, ops(n.group("no")), nil)), "CreateGroup needs")
	g := n.group("kiosks")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g), nil)))
	wantReject(t, n.apply(n.changeSet(appr, ops(&raftv1.ApproveDevice{DeviceId: kiosk, GroupIds: []string{g.Id}}), nil)), "with a profile or groups")
	mustApply(t, n.apply(n.changeSet(appr, ops(&raftv1.ApproveDevice{DeviceId: kiosk}), nil)))
	if s, _, _, _ := n.device("kiosk"); s != "active" {
		t.Errorf("kiosk %s", s)
	}
	wantReject(t, n.apply(n.changeSet(appr, ops(&raftv1.ApproveDevice{DeviceId: kiosk}), nil)), "not pending")

	// A user without roles can rename the own device, not other devices.
	mustApply(t, n.apply(n.changeSet(plain, ops(&raftv1.RenameDevice{DeviceId: plain.device, Name: "pat-laptop"}), nil)))
	wantReject(t, n.apply(n.changeSet(plain, ops(&raftv1.RenameDevice{DeviceId: kiosk, Name: "mine"}), nil)), "another owner")
	wantReject(t, n.apply(n.changeSet(plain, ops(&raftv1.RenameDevice{DeviceId: plain.device, Name: "kiosk"}), nil)), "in use")

	// "Add device" (question 85): a user without roles can create only a single-use token for the own user in the
	// mode approval. The new device waits for an admin.
	const only = "only a single-use token for the own user in the mode approval"
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", plain.user, "auto", 1)), nil)), only)
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", plain.user, "holding", 1)), nil)), only)
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", plain.user, "approval", 0)), nil)), only)
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", plain.user, "approval", 2)), nil)), only)
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", admin.user, "approval", 1)), nil)), only)
	prf := n.profile("pats")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	wantReject(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "profile", prf.Id, "approval", 1)), nil)), only)
	mustApply(t, n.apply(n.changeSet(plain, ops(n.token("pat-2", "user", plain.user, "approval", 1)), nil)))
	mustApply(t, n.apply(n.enroll("pat-2", "pat-phone", nil)))
	if s, _, _, _ := n.device("pat-phone"); s != "pending" {
		t.Errorf("pat-phone %s, want pending", s)
	}
	// An approver is not an admin: the same rule.
	wantReject(t, n.apply(n.changeSet(appr, ops(n.token("abe-2", "user", appr.user, "auto", 1)), nil)), only)
}

func TestOwnerInvariant(t *testing.T) {
	n := newAdminNet(t)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "disabled"}), nil)), "invariant")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"admin"}}), nil)), "invariant")
	// With a second owner, the first can step down.
	second := n.addUser("bob", "owner")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"admin"}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"owner"}}), nil)), "roles [owner]")
	mustApply(t, n.apply(n.changeSet(second, ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"owner"}}), nil)))
}

func TestDeviceLifecycle(t *testing.T) {
	n := newAdminNet(t)
	n.addProfileToken("srv", "holding", 0)
	mustApply(t, n.apply(n.enroll("srv", "db", nil)))
	var dev string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	set := func(state string) []byte {
		return n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: dev, State: state}), nil)
	}
	wantReject(t, n.apply(set("active")), "no change from quarantined")
	g := n.group("db")
	prf := n.profile("database")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, prf, &raftv1.ApproveDevice{DeviceId: dev, ProfileId: prf.Id,
		GroupIds: []string{g.Id}}), nil)))
	var owner string
	if err := n.db.QueryRow(`SELECT owner_profile_id FROM devices WHERE id = ?`, dev).Scan(&owner); err != nil || owner != prf.Id {
		t.Errorf("owner %q, %v", owner, err)
	}
	mustApply(t, n.apply(set("suspended")))
	wantReject(t, n.apply(set("suspended")), "no change")
	mustApply(t, n.apply(set("active")))
	n.exec(`INSERT INTO issued_certs VALUES (x'01', ?, ?, ?, 'operational', 1, ?, 0, NULL)`, n.f.payload.GetNetworkId(), dev,
		n.f.manifest.GetNodes()[0].GetId(), n.now+5000)
	mustApply(t, n.apply(set("revoked")))
	var reuse int64
	if err := n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = 17`).Scan(&reuse); err != nil {
		t.Fatal(err)
	}
	if want := n.now + 5000 + pki.ClockTolerance.Milliseconds(); reuse != want {
		t.Errorf("reuse_after %d, want %d", reuse, want)
	}
	wantReject(t, n.apply(set("active")), "revoked")
	// The name is free again, the address is not.
	n.addProfileToken("srv2", "auto", 0)
	mustApply(t, n.apply(n.enroll("srv2", "db", nil)))
	if _, ip4, _, _ := n.device("db"); ip4 != "10.87.0.18" {
		t.Errorf("new db device got %s", ip4)
	}
}

func TestGroupsAndTokens(t *testing.T) {
	n := newAdminNet(t)
	g := n.group("eng")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g,
		&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{g.Id}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.group("eng")), nil)), "in use")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGroup{Id: newID(t, ids.Group, n.f.now), Name: "mg:member"}), nil)), "reserved")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.Id}, n.group("eng")), nil)))
	if count(t, n.db, "device_groups") != 0 {
		t.Error("memberships of the deleted group remain")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{g.Id}}), nil)), "does not exist")

	prf := n.profile("kiosk")
	tok := n.token("kiosk token", "profile", prf.Id, "auto", 5)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, tok), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.token("r", "profile", prf.Id, "auto-restricted", 0)), nil)), "release 0.17") // the gate (plans/29)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.token("u", "user", "usr_x", "auto", 1)), nil)), "does not exist")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RevokeToken{TokenId: tok.Id}), nil)))
	wantReject(t, n.apply(n.enroll("kiosk token", "k1", nil)), "revoked")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RevokeToken{TokenId: tok.Id}), nil)), "does not exist")

	// PutProfile updates in place.
	prf.Name = "kiosk2"
	prf.Flags = []string{"gateway", "gateway"}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(prf), nil)), "twice")
	prf.Flags = nil
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	var name string
	if err := n.db.QueryRow(`SELECT name FROM profiles WHERE id = ?`, prf.Id).Scan(&name); err != nil || name != "kiosk2" {
		t.Errorf("profile name %q, %v", name, err)
	}
}

// TestPolicyCheck: SetPolicy is checked after all operations of the change set; later deletions are not blocked.
func TestPolicyCheck(t *testing.T) {
	n := newAdminNet(t)
	set := func(text string) *raftv1.SetPolicy { return &raftv1.SetPolicy{Text: text} }
	n.addProfileToken("srv", "auto", 0)
	mustApply(t, n.apply(n.enroll("srv", "nas", nil)))
	var nas string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'nas'`).Scan(&nas); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(set("allow from any to any")), nil)), "policy: line 1: expected")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(set("allow from group:eng to any icmp\n")), nil)), "group:eng does not exist")
	// The group made in the same change set, after the policy operation, is known.
	g := n.group("eng")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set("allow from group:eng, user:alice to device:nas icmp\n"), g), nil)))
	// A later deletion of the group or a revocation of the device is not blocked by the policy.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.Id}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: nas, State: "revoked"}), nil)))
	// A new policy text must be valid again.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(set("allow from user:alice to device:nas icmp\n")), nil)), "device:nas does not exist")
}

// TestChangeSetDeterministic replays the whole log (with rejected entries) on a second node.
func TestChangeSetDeterministic(t *testing.T) {
	n := newAdminNet(t)
	ann := n.addUser("ann", "admin")
	g := n.group("eng")
	n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetPolicy{Text: "allow from group:eng to any icmp\n"}), nil))
	n.apply(n.changeSet(ann, ops(n.group("eng")), nil)) // rejected: name in use
	n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: ann.device, State: "revoked"}), nil))

	b, db := newFSM(t, n.m.cfg.NetworkFingerprint)
	for i, e := range n.log {
		if _, err := b.Apply(ctx, uint64(i+1), 1, e); err != nil {
			t.Fatal(err)
		}
	}
	if count(t, db, "command_rejections") != 1 {
		t.Errorf("%d rejections, want 1", count(t, db, "command_rejections"))
	}
	if dump(t, n.db) != dump(t, db) {
		t.Error("states differ")
	}
}

// TestRollback: the undo operations of a revision restore the state before it (plans/11).
func TestRollback(t *testing.T) {
	n := newAdminNet(t)
	g := n.group("eng")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetPolicy{Text: "allow from any to any icmp\n"}), nil)))
	type snapshot struct{ policy, name, groups string }
	read := func() snapshot {
		var s snapshot
		_ = n.db.QueryRow(`SELECT text FROM policies`).Scan(&s.policy)
		_ = n.db.QueryRow(`SELECT name FROM devices WHERE id = ?`, n.owner.device).Scan(&s.name)
		_ = n.db.QueryRow(`SELECT coalesce(group_concat(group_id), '') FROM device_groups WHERE device_id = ?`, n.owner.device).Scan(&s.groups)
		return s
	}
	before := read()
	h := n.group("ops")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(h,
		&raftv1.SetPolicy{Text: "allow from group:ops to any tcp/22\n"},
		&raftv1.RenameDevice{DeviceId: n.owner.device, Name: "renamed"},
		&raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{g.Id, h.Id}},
	), nil)))
	if read() == before {
		t.Fatal("the change set changed nothing")
	}
	var raw []byte
	if err := n.db.QueryRow(`SELECT undo FROM revisions WHERE number = 2`).Scan(&raw); err != nil || raw == nil {
		t.Fatalf("undo of revision 2: %v", err)
	}
	undo := &raftv1.OperationList{}
	if err := proto.Unmarshal(raw, undo); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, undo.GetOperations(), nil)))
	if after := read(); after != before {
		t.Errorf("after the rollback %+v, want %+v", after, before)
	}
	var live int
	_ = n.db.QueryRow(`SELECT count(*) FROM groups WHERE id = ? AND deleted_ms IS NULL`, h.Id).Scan(&live)
	if live != 0 {
		t.Error("the group of the reverted revision is still there")
	}
	// A revocation is final: the revision has no undo operations.
	n.addProfileToken("srv", "auto", 0)
	mustApply(t, n.apply(n.enroll("srv", "db", nil)))
	var db string
	_ = n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&db)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: db, State: "revoked"}), nil)))
	var none []byte
	_ = n.db.QueryRow(`SELECT undo FROM revisions ORDER BY number DESC LIMIT 1`).Scan(&none)
	if none != nil {
		t.Error("a revocation has undo operations")
	}
}

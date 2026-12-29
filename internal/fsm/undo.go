package fsm

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// inverse returns the operation that reverts op, from the state before op (rollback, plans/11). ok is false for an
// operation without an inverse; the revision is then not reversible. The inverse is checked again when the
// rollback change set is applied (roles, conflicts with later changes).
func (c *changeSet) inverse(ctx context.Context, op *raftv1.Operation) (inv *raftv1.Operation, ok bool, err error) {
	q := c.tx
	wrap := func(o *raftv1.Operation) (*raftv1.Operation, bool, error) { return o, true, nil }
	switch o := op.GetOp().(type) {
	case *raftv1.Operation_SetManagedScopes: // plan 43 §7: the scopes before
		scopes, err := ManagedScopes(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetManagedScopes{SetManagedScopes: &raftv1.SetManagedScopes{
			Scopes: scopes}}})
	case *raftv1.Operation_PutK8SCluster: // plan 56 §4: the cluster before, or its removal
		before, err := K8sClusterOf(ctx, q, o.PutK8SCluster.GetId())
		if err != nil {
			return nil, false, err
		}
		if before == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_RemoveK8SCluster{RemoveK8SCluster: &raftv1.RemoveK8SCluster{
				ClusterId: o.PutK8SCluster.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutK8SCluster{PutK8SCluster: before}})
	case *raftv1.Operation_PutWorkloadClass: // plan 73 §12: the class before, or its removal
		before, err := WorkloadClassOf(ctx, q, o.PutWorkloadClass.GetId())
		if err != nil {
			return nil, false, err
		}
		if before == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_RemoveWorkloadClass{RemoveWorkloadClass: &raftv1.RemoveWorkloadClass{
				ClassId: o.PutWorkloadClass.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutWorkloadClass{PutWorkloadClass: before}})
	case *raftv1.Operation_CreateWorkloadToken:
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_RevokeWorkloadToken{RevokeWorkloadToken: &raftv1.RevokeWorkloadToken{
			TokenId: o.CreateWorkloadToken.GetId()}}})
	case *raftv1.Operation_SetWorkloadClassState:
		var state string
		if err := q.QueryRowContext(ctx, `SELECT state FROM workload_classes WHERE id = ?`,
			o.SetWorkloadClassState.GetClassId()).Scan(&state); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWorkloadClassState{SetWorkloadClassState: &raftv1.SetWorkloadClassState{
			ClassId: o.SetWorkloadClassState.GetClassId(), State: state}}})
	case *raftv1.Operation_CreateUser:
		// There is no delete operation: the rollback disables the user.
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: &raftv1.SetUserState{
			UserId: o.CreateUser.GetId(), State: "disabled"}}})
	case *raftv1.Operation_SetUserRoles:
		roles, err := column(ctx, q, `SELECT role FROM user_roles WHERE user_id = ? ORDER BY role`, o.SetUserRoles.GetUserId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetUserRoles{SetUserRoles: &raftv1.SetUserRoles{
			UserId: o.SetUserRoles.GetUserId(), Roles: roles}}})
	case *raftv1.Operation_SetUserState:
		var state string
		if err := q.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ?`, o.SetUserState.GetUserId()).Scan(&state); err != nil {
			return nilIfMissing(err)
		}
		if state != "active" && state != "disabled" {
			return nil, false, nil
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: &raftv1.SetUserState{
			UserId: o.SetUserState.GetUserId(), State: state}}})
	case *raftv1.Operation_CreateGroup:
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_DeleteGroup{DeleteGroup: &raftv1.DeleteGroup{GroupId: o.CreateGroup.GetId()}}})
	case *raftv1.Operation_SetGroupDescription:
		var d string
		if err := q.QueryRowContext(ctx, `SELECT description FROM groups WHERE id = ?`,
			o.SetGroupDescription.GetGroupId()).Scan(&d); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetGroupDescription{SetGroupDescription: &raftv1.SetGroupDescription{
			GroupId: o.SetGroupDescription.GetGroupId(), Description: d}}})
	case *raftv1.Operation_SetGroupMembers:
		g := o.SetGroupMembers.GetGroupId()
		users, err := column(ctx, q, `SELECT user_id FROM user_groups WHERE group_id = ? ORDER BY user_id`, g)
		if err != nil {
			return nil, false, err
		}
		devices, err := column(ctx, q, `SELECT device_id FROM device_groups WHERE group_id = ? ORDER BY device_id`, g)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: &raftv1.SetGroupMembers{
			GroupId: g, UserIds: users, DeviceIds: devices}}})
	case *raftv1.Operation_PutProfile:
		old := &raftv1.PutProfile{Id: o.PutProfile.GetId()}
		var lh, relay, gw bool
		err := q.QueryRowContext(ctx, `SELECT name, outage_budget_ms, bootstrap_lifetime_ms, approval_mode, lighthouse, relay,
				gateway, key_rotation_ms, max_replica_staleness_ms, strict_outbound, enroll_without_quorum
			FROM profiles WHERE id = ? AND deleted_ms IS NULL`, old.Id).Scan(&old.Name, &old.OutageBudgetMs,
			&old.BootstrapLifetimeMs, &old.ApprovalMode, &lh, &relay, &gw, &old.KeyRotationMs, &old.MaxReplicaStalenessMs,
			&old.StrictOutbound, &old.EnrollWithoutQuorum)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil // a new profile: there is no delete operation
		}
		if err != nil {
			return nil, false, err
		}
		for flag, on := range map[string]bool{"gateway": gw, "lighthouse": lh, "relay": relay} {
			if on {
				old.Flags = append(old.Flags, flag)
			}
		}
		sortStrings(old.Flags)
		if old.GroupIds, err = column(ctx, q, `SELECT group_id FROM profile_groups WHERE profile_id = ? ORDER BY group_id`, old.Id); err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutProfile{PutProfile: old}})
	case *raftv1.Operation_SetPolicy:
		var text string
		if err := q.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, c.net.id).Scan(&text); err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetPolicy{SetPolicy: &raftv1.SetPolicy{Text: text}}})
	case *raftv1.Operation_CreateToken:
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_RevokeToken{RevokeToken: &raftv1.RevokeToken{TokenId: o.CreateToken.GetId()}}})
	case *raftv1.Operation_SetStepUpEachChange:
		on, err := stepUpEachChange(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetStepUpEachChange{SetStepUpEachChange: &raftv1.SetStepUpEachChange{Enabled: on}}})
	case *raftv1.Operation_SetBackupRecipients:
		rs, err := BackupRecipients(ctx, q)
		if err != nil || len(rs) == 0 {
			return nil, false, err // the first recipients: no undo (none is not a valid value)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetBackupRecipients{SetBackupRecipients: &raftv1.SetBackupRecipients{Recipients: rs}}})
	case *raftv1.Operation_SetAuditRetention:
		ms, err := auditRetention(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetAuditRetention{SetAuditRetention: &raftv1.SetAuditRetention{RetentionMs: ms}}})
	case *raftv1.Operation_SetStepUpCritical:
		p, err := stepUpPolicy(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetStepUpCritical{SetStepUpCritical: &raftv1.SetStepUpCritical{Policy: p}}})
	case *raftv1.Operation_SetAuthMethods:
		// A method that goes loses its data: that is not reversible. Only an addition is reversible.
		have, err := authMethods(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		for m := range have {
			if !slices.Contains(o.SetAuthMethods.GetMethods(), m) {
				return nil, false, nil
			}
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetAuthMethods{SetAuthMethods: &raftv1.SetAuthMethods{
			Methods: sortedKeys(have)}}})
	case *raftv1.Operation_SetNodeRouting:
		var on bool
		if err := q.QueryRowContext(ctx, `SELECT node_routing FROM networks`).Scan(&on); err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetNodeRouting{SetNodeRouting: &raftv1.SetNodeRouting{Enabled: on}}})
	case *raftv1.Operation_SetNodeStrictOutbound:
		var strict bool
		if err := q.QueryRowContext(ctx, `SELECT strict_outbound FROM nodes WHERE id = ?`,
			o.SetNodeStrictOutbound.GetNodeId()).Scan(&strict); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetNodeStrictOutbound{SetNodeStrictOutbound: &raftv1.SetNodeStrictOutbound{
			NodeId: o.SetNodeStrictOutbound.GetNodeId(), Strict: strict}}})
	case *raftv1.Operation_SetDeviceFeatureSettings:
		quota, grace, _, err := DeviceFeatureSettings(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceFeatureSettings{SetDeviceFeatureSettings: &raftv1.SetDeviceFeatureSettings{
			QuotaPercent: uint32(quota), GraceMs: grace.Milliseconds()}}})
	case *raftv1.Operation_SetDebugAllowed:
		on, err := debugAllowed(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDebugAllowed{SetDebugAllowed: &raftv1.SetDebugAllowed{Allowed: on}}})
	case *raftv1.Operation_SetEdgeAttachment:
		return c.edgeInverse(ctx, o.SetEdgeAttachment)
	case *raftv1.Operation_SetScimToken:
		return c.scimTokenInverse(ctx, o.SetScimToken)
	case *raftv1.Operation_SetNetworkIdle: // release 0.28 (plan 35)
		old := &raftv1.SetNetworkIdle{}
		if err := q.QueryRowContext(ctx, `SELECT idle_user_ms, idle_service_ms, confirm_user_ms, confirm_service_ms
			FROM networks WHERE id = ?`, c.net.id).Scan(&old.IdleUserMs, &old.IdleServiceMs, &old.ConfirmUserMs,
			&old.ConfirmServiceMs); err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetNetworkIdle{SetNetworkIdle: old}})
	case *raftv1.Operation_SetIdleLimit:
		id := o.SetIdleLimit.GetSubjectId()
		table := map[string]string{"usr_": "users", "prf_": "profiles", "dev_": "devices", "grp_": "groups"}[strings.SplitN(id, "_", 2)[0]+"_"]
		if table == "" {
			return nil, false, nil // the operation rejects it
		}
		var idle, confirm sql.NullInt64
		if err := q.QueryRowContext(ctx, `SELECT idle_ms, confirm_ms FROM `+table+` WHERE id = ?`, id).Scan(&idle,
			&confirm); err != nil {
			return nil, false, nil // no such subject: the operation rejects it
		}
		v := func(n sql.NullInt64) int64 {
			if !n.Valid {
				return -1
			}
			return n.Int64
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetIdleLimit{SetIdleLimit: &raftv1.SetIdleLimit{SubjectId: id,
			IdleMs: v(idle), ConfirmMs: v(confirm)}}})
	case *raftv1.Operation_SetDeviceLimit: // release 0.57 (plan 70 §10a)
		old, err := c.deviceLimitInverse(ctx, q, o.SetDeviceLimit)
		if err != nil || old == nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceLimit{SetDeviceLimit: old}})
	case *raftv1.Operation_SetPathReports:
		on, history, err := PathSettings(ctx, q, c.net.id)
		if err != nil || (on && !o.SetPathReports.GetOn()) {
			return nil, false, err // off deletes the reports of the devices
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetPathReports{SetPathReports: &raftv1.SetPathReports{On: on,
			HistoryMs: history.Milliseconds()}}})
	case *raftv1.Operation_SetOidcRoleDevice:
		mode, err := OidcRoleDevice(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetOidcRoleDevice{SetOidcRoleDevice: &raftv1.SetOidcRoleDevice{Mode: mode}}})
	case *raftv1.Operation_SetOidcLocalCredentials:
		mode, err := OidcLocalCredentials(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetOidcLocalCredentials{SetOidcLocalCredentials: &raftv1.SetOidcLocalCredentials{Mode: mode}}})
	case *raftv1.Operation_SetWebhook:
		w, ok, err := LoadWebhook(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWebhook{SetWebhook: &raftv1.SetWebhook{Remove: true}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWebhook{SetWebhook: &raftv1.SetWebhook{Url: w.URL,
			Events: w.Events, SealedSecret: w.SealedSecret, SealedUrl: w.SealedURL}}})
	case *raftv1.Operation_SetRequestAccess:
		on, err := RequestAccessOn(ctx, q, c.net.id)
		if err != nil || (on && !o.SetRequestAccess.GetOn()) {
			return nil, false, err // off deletes the open requests
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetRequestAccess{SetRequestAccess: &raftv1.SetRequestAccess{On: on}}})
	case *raftv1.Operation_SetGroupIdp:
		var idp, value sql.NullString
		var approve bool
		if err := q.QueryRowContext(ctx, `SELECT idp_id, idp_value, idp_approve FROM groups WHERE id = ?`,
			o.SetGroupIdp.GetGroupId()).Scan(&idp, &value, &approve); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetGroupIdp{SetGroupIdp: &raftv1.SetGroupIdp{
			GroupId: o.SetGroupIdp.GetGroupId(), IdpId: idp.String, IdpValue: value.String, Approve: approve}}})
	case *raftv1.Operation_PutIdp, *raftv1.Operation_RemoveIdp, *raftv1.Operation_SetUserIdp, *raftv1.Operation_SetIdentityRules:
		return c.idpInverse(ctx, op)
	case *raftv1.Operation_SetPresence:
		on, err := PresenceOn(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: &raftv1.SetPresence{On: on}}})
	case *raftv1.Operation_SetDeviceLifecycle:
		l, err := loadLifecycle(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceLifecycle{SetDeviceLifecycle: &raftv1.SetDeviceLifecycle{
			RestrictedMs: l.restrictedMs, PendingExpiryMs: l.pendingExpiryMs, RestrictedForUsers: l.forUsers}}})
	case *raftv1.Operation_HoldDeviceFeature:
		st, err := loadDeviceFeature(ctx, q, c.net.id, o.HoldDeviceFeature.GetFeature())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_HoldDeviceFeature{HoldDeviceFeature: &raftv1.HoldDeviceFeature{
			Feature: st.name, Hold: st.held}}})
	case *raftv1.Operation_SetNodeRelay:
		var relay bool
		if err := q.QueryRowContext(ctx, `SELECT relay FROM nodes WHERE id = ?`, o.SetNodeRelay.GetNodeId()).Scan(&relay); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: &raftv1.SetNodeRelay{
			NodeId: o.SetNodeRelay.GetNodeId(), Relay: relay}}})
	case *raftv1.Operation_SetNodeGroups:
		groups, err := column(ctx, q, `SELECT group_id FROM node_groups WHERE node_id = ? ORDER BY group_id`, o.SetNodeGroups.GetNodeId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetNodeGroups{SetNodeGroups: &raftv1.SetNodeGroups{
			NodeId: o.SetNodeGroups.GetNodeId(), GroupIds: groups}}})
	case *raftv1.Operation_SetDeviceGroups:
		groups, err := column(ctx, q, `SELECT group_id FROM device_groups WHERE device_id = ? ORDER BY group_id`, o.SetDeviceGroups.GetDeviceId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: &raftv1.SetDeviceGroups{
			DeviceId: o.SetDeviceGroups.GetDeviceId(), GroupIds: groups}}})
	case *raftv1.Operation_SetDeviceState:
		var state string
		if err := q.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, o.SetDeviceState.GetDeviceId()).Scan(&state); err != nil {
			return nilIfMissing(err)
		}
		if o.SetDeviceState.GetState() == "revoked" || (state != "active" && state != "suspended") {
			return nil, false, nil // a revocation is final
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceState{SetDeviceState: &raftv1.SetDeviceState{
			DeviceId: o.SetDeviceState.GetDeviceId(), State: state}}})
	case *raftv1.Operation_RenameDevice:
		var name string
		if err := q.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, o.RenameDevice.GetDeviceId()).Scan(&name); err != nil {
			return nilIfMissing(err)
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_RenameDevice{RenameDevice: &raftv1.RenameDevice{
			DeviceId: o.RenameDevice.GetDeviceId(), Name: name}}})
	case *raftv1.Operation_PutDnsRecord:
		old, err := dnsRecordBefore(ctx, q, o.PutDnsRecord.GetId())
		if err != nil {
			return nil, false, err
		}
		if old == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_DeleteDnsRecord{DeleteDnsRecord: &raftv1.DeleteDNSRecord{
				Id: o.PutDnsRecord.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: old}})
	case *raftv1.Operation_DeleteDnsRecord:
		old, err := dnsRecordBefore(ctx, q, o.DeleteDnsRecord.GetId())
		if err != nil || old == nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: old}})
	case *raftv1.Operation_PutRoute:
		old, err := routeBefore(ctx, q, o.PutRoute.GetId())
		if err != nil {
			return nil, false, err
		}
		if old == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_DeleteRoute{DeleteRoute: &raftv1.DeleteRoute{
				Id: o.PutRoute.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: old}})
	case *raftv1.Operation_DeleteRoute:
		old, err := routeBefore(ctx, q, o.DeleteRoute.GetId())
		if err != nil || old == nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: old}})
	case *raftv1.Operation_PutExitNode:
		old, err := exitNodeBefore(ctx, q, o.PutExitNode.GetId())
		if err != nil {
			return nil, false, err
		}
		if old == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_DeleteExitNode{DeleteExitNode: &raftv1.DeleteExitNode{
				Id: o.PutExitNode.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: old}})
	case *raftv1.Operation_DeleteExitNode:
		// The offers lose the exit node; the undo does not give it back to them.
		old, err := exitNodeBefore(ctx, q, o.DeleteExitNode.GetId())
		if err != nil || old == nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: old}})
	case *raftv1.Operation_SetUnmanagedClients:
		old, err := unmanagedGateBefore(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: old}})
	case *raftv1.Operation_SetWireGuardRanges:
		old, err := wireGuardRangesBefore(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWireGuardRanges{SetWireGuardRanges: old}})
	case *raftv1.Operation_SetWireGuardGate:
		old, err := wireGuardGateBefore(ctx, q)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWireGuardGate{SetWireGuardGate: old}})
	case *raftv1.Operation_PutWireGuardBridge:
		old, err := wireGuardBridgeBefore(ctx, q, o.PutWireGuardBridge.GetId())
		if err != nil {
			return nil, false, err
		}
		if old == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_DeleteWireGuardBridge{
				DeleteWireGuardBridge: &raftv1.DeleteWireGuardBridge{Id: o.PutWireGuardBridge.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: old}})
	case *raftv1.Operation_SetWireGuardOffer:
		old, err := wireGuardOfferBefore(ctx, q, o.SetWireGuardOffer.GetTargetKind(), o.SetWireGuardOffer.GetTargetId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetWireGuardOffer{SetWireGuardOffer: old}})
	case *raftv1.Operation_SetDeviceServices:
		old, err := deviceServicesBefore(ctx, q, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: old}})
	case *raftv1.Operation_PutServiceOffer:
		old, err := serviceOfferBefore(ctx, q, c.net.id, o.PutServiceOffer.GetTargetKind(), o.PutServiceOffer.GetTargetId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutServiceOffer{PutServiceOffer: old}})
	case *raftv1.Operation_PutService:
		old, err := serviceBefore(ctx, q, o.PutService.GetId())
		if err != nil {
			return nil, false, err
		}
		if old == nil {
			return wrap(&raftv1.Operation{Op: &raftv1.Operation_RemoveService{
				RemoveService: &raftv1.RemoveService{Id: o.PutService.GetId()}}})
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutService{PutService: old}})
	case *raftv1.Operation_RemoveService:
		return nil, false, nil // the identities ended; a new service gets new identities
	case *raftv1.Operation_SetServiceReporting:
		// The undo of a request ends it; the undo of an end does not request again (the local consent stays).
		if !o.SetServiceReporting.GetOn() {
			return nil, false, nil
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetServiceReporting{
			SetServiceReporting: &raftv1.SetServiceReporting{DeviceId: o.SetServiceReporting.GetDeviceId()}}})
	case *raftv1.Operation_ApproveService:
		// The undo removes the service: the host can request it again.
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_RemoveService{
			RemoveService: &raftv1.RemoveService{Id: o.ApproveService.GetId()}}})
	case *raftv1.Operation_AddWireGuardPeer:
		// The undo ends the peer (its key and its address are not used again).
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_RevokeWireGuardPeer{
			RevokeWireGuardPeer: &raftv1.RevokeWireGuardPeer{Id: o.AddWireGuardPeer.GetId()}}})
	case *raftv1.Operation_ApproveWireGuardPeer, *raftv1.Operation_RenewWireGuardPeer,
		*raftv1.Operation_RekeyWireGuardPeer, *raftv1.Operation_RevokeWireGuardPeer,
		*raftv1.Operation_RekeyWireGuardBridge:
		return nil, false, nil // an ended peer stays ended; an old key is not used again
	case *raftv1.Operation_DeleteWireGuardBridge:
		old, err := wireGuardBridgeBefore(ctx, q, o.DeleteWireGuardBridge.GetId())
		if err != nil || old == nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: old}})
	case *raftv1.Operation_AddUnmanagedDevice:
		// There is no delete operation: the rollback revokes the device.
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetDeviceState{SetDeviceState: &raftv1.SetDeviceState{
			DeviceId: o.AddUnmanagedDevice.GetDeviceId(), State: "revoked"}}})
	case *raftv1.Operation_SetSetting:
		old, err := settingBefore(ctx, q, o.SetSetting)
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetSetting{SetSetting: old}})
	case *raftv1.Operation_SetExitOffer:
		old, err := exitOfferBefore(ctx, q, o.SetExitOffer.GetTargetKind(), o.SetExitOffer.GetTargetId())
		if err != nil {
			return nil, false, err
		}
		return wrap(&raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: old}})
	}
	// DeleteGroup, RevokeToken, ApproveDevice: no inverse.
	return nil, false, nil
}

// nilIfMissing: a missing object means that the operation will be rejected anyway; no inverse.
func nilIfMissing(err error) (*raftv1.Operation, bool, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return nil, false, err
}

// column returns the first column of a query.
func column(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

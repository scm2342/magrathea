package mcp

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestGuardRails (plan 55 §3): MCP never proposes an operation of its guard rails, also not through a tool that
// copies operations (propose_change_rollback, propose_change_rebase): the roles, the authentication, the approval
// requirements, the identity rules, the trust of the nodes and the root, the secrets, the debug mode on, the backups.
func TestGuardRails(t *testing.T) {
	refused := []*raftv1.Operation{
		admin.Op(&raftv1.SetUserRoles{UserId: "usr_1", Roles: []string{"owner"}}),
		admin.Op(&raftv1.CreateUser{Id: "usr_2", Login: "eve", Roles: []string{"admin"}}),
		admin.Op(&raftv1.DecideAccessRequest{RequestId: "req_1", Approve: true,
			NewUser: &raftv1.CreateUser{Login: "eve", Roles: []string{"viewer"}}}),
		admin.Op(&raftv1.SetAuthMethods{}), admin.Op(&raftv1.SetStepUpCritical{}), admin.Op(&raftv1.SetStepUpEachChange{}),
		admin.Op(&raftv1.SetApprovalRequirements{}), admin.Op(&raftv1.CancelApprovalLowering{}),
		admin.Op(&raftv1.SetIdentityRules{}), admin.Op(&raftv1.SetOidcRoleDevice{}),
		admin.Op(&raftv1.SetRoot{}), admin.Op(&raftv1.AddNode{}), admin.Op(&raftv1.SetNodeRole{}),
		admin.Op(&raftv1.RemoveNode{}), admin.Op(&raftv1.SetNodeCredentials{}), admin.Op(&raftv1.SetCredentialNodes{}),
		admin.Op(&raftv1.SetConfigAgreement{}), admin.Op(&raftv1.SetEntitlements{}), admin.Op(&raftv1.SetNodeEndpoints{}),
		admin.Op(&raftv1.ApproveCARotation{}), admin.Op(&raftv1.RequestNodeKeys{}), admin.Op(&raftv1.ApproveNodeKeys{}),
		admin.Op(&raftv1.CreateToken{Id: "tok_1", ReplacesDeviceId: "dev_1"}),
		admin.Op(&raftv1.SetWebhook{Url: "https://hook.example"}), admin.Op(&raftv1.CreateProposer{}),
		admin.Op(&raftv1.AddWireGuardPeer{KeyByFrontend: true}), admin.Op(&raftv1.RekeyWireGuardPeer{KeyByFrontend: true}),
		admin.Op(&raftv1.SetScimToken{IdpId: "idp_1", TokenHash: []byte{1}}),
		admin.Op(&raftv1.SetDebugSession{DeviceId: "dev_1", UntilMs: 1}), admin.Op(&raftv1.SetDebugAllowed{Allowed: true}),
		admin.Op(&raftv1.SetBackupTarget{}), admin.Op(&raftv1.RemoveBackupTarget{}), admin.Op(&raftv1.CancelBackupTarget{}),
		admin.Op(&raftv1.SetBackupPolicy{}), admin.Op(&raftv1.SetBackupRecipients{}), admin.Op(&raftv1.SetBackupKeyHolder{}),
		admin.Op(&raftv1.AttestBackupKey{}), admin.Op(&raftv1.ConfirmAccessEntry{}),
		admin.Op(&raftv1.PutDocument{Type: "debug-grant", DebugGrant: &signv1.DebugGrant{Mcp: true}}),  // S-285
		admin.Op(&raftv1.PutDocument{Type: "reporting", Reporting: &signv1.ReportingGrant{Mcp: true}}), // plan 65 §4
	}
	for _, op := range refused {
		if guardRail(op) == "" {
			t.Errorf("MCP may propose %v", op)
		}
	}
	permitted := []*raftv1.Operation{
		admin.Op(&raftv1.CreateUser{Id: "usr_2", Login: "eve"}), admin.Op(&raftv1.RenameDevice{DeviceId: "dev_1"}),
		admin.Op(&raftv1.CreateToken{Id: "tok_1", Kind: "user"}), admin.Op(&raftv1.SetWebhook{Remove: true}),
		admin.Op(&raftv1.AddWireGuardPeer{PublicKey: "k"}), admin.Op(&raftv1.RekeyWireGuardPeer{PublicKey: "k"}),
		admin.Op(&raftv1.SetScimToken{IdpId: "idp_1", Remove: true}), admin.Op(&raftv1.SetDebugSession{DeviceId: "dev_1"}),
		admin.Op(&raftv1.SetDebugAllowed{}), admin.Op(&raftv1.DecideAccessRequest{RequestId: "req_1", Approve: true,
			NewUser: &raftv1.CreateUser{Login: "eve"}}),
	}
	for _, op := range permitted {
		if r := guardRail(op); r != "" {
			t.Errorf("MCP may not propose %v: %s", op, r)
		}
	}
	// Through the tools that copy operations: the server refuses them before the proposal.
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"propose_change_rebase", map[string]any{"change_set_id": "chg_R"}}, {"propose_change_rollback", map[string]any{"revision": 6}}} {
		out, isErr := cs.call(t, c.tool, c.args)
		if !isErr || !strings.Contains(out, "guard rail") || len(f.proposed) != 0 {
			t.Errorf("%s: %s (proposed %v)", c.tool, out, f.proposed)
		}
	}
}

// TestS285DebugGrantAndSecret (SR-2026-12-13): a next version of a debug grant through MCP turns the MCP sessions off
// (before the fix it kept them, and could widen the scopes); a rebase does not copy a sealed client secret of an IdP.
func TestS285DebugGrantAndSecret(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "propose_document_put", map[string]any{"id": "doc_G", "scopes": []string{"state", "network"}})
	if isErr || len(f.proposed) != 1 {
		t.Fatalf("the next version of the grant: %s", out)
	}
	if g := f.proposed[0].GetPutDocument().GetDebugGrant(); g.GetMcp() || len(g.GetScopes()) != 2 {
		t.Errorf("the next version through MCP: %v", g)
	}
	f.proposed = nil
	if out, isErr := cs.call(t, "propose_change_rebase", map[string]any{"change_set_id": "chg_I"}); !isErr ||
		!strings.Contains(out, "guard rail") || f.proposed != nil {
		t.Errorf("a rebase with a sealed client secret: %s", out)
	}
}

// mcpProposable are the operation types that MCP may propose (plan 55 §3 and §7), with the zero values of their fields;
// guardRail refuses some of them for some values (a role, a debug session on, a grant with MCP).
var mcpProposable = []string{
	"create_user", "set_user_state", "create_group", "delete_group", "set_group_members", "put_profile",
	"set_policy", "create_token", "revoke_token", "approve_device", "set_device_groups", "set_device_state",
	"rename_device", "put_dns_record", "delete_dns_record", "set_voter_settings", "set_replica_staleness",
	"rollout_now", "continue_rollout", "set_telemetry_export", "put_route", "delete_route", "put_exit_node",
	"delete_exit_node", "set_exit_offer", "set_setting", "set_unmanaged_clients", "add_unmanaged_device",
	"authorize_unmanaged_certificate", "set_node_groups", "set_node_strict_outbound", "set_node_routing",
	"set_audit_retention", "set_node_relay", "set_device_feature_settings", "hold_device_feature",
	"enable_device_feature", "set_device_lifecycle", "set_debug_session", "set_debug_allowed", "remove_user",
	"set_presence", "put_idp", "remove_idp", "set_user_idp", "decide_rule_membership", "set_group_idp",
	"set_edge_attachment", "set_request_access", "decide_access_request", "decide_scim_hold",
	"confirm_oidc_device", "set_path_reports", "set_network_idle", "set_idle_limit", "confirm_device",
	"put_document", "set_document_required", "retire_document", "enforce_document", "set_oidc_local_credentials",
	"remove_local_credentials", "revoke_proposer", "set_managed_scopes", "set_group_description",
	"put_k8s_cluster", "remove_k8s_cluster", "unpublish_service", // release 0.47 (plan 56 §4): as an IdP, a proposal that a person approves
	// release 0.50 (plan 58 §9): as the gate of unmanaged devices; a peer only with the public key of the client
	"set_wire_guard_ranges", "set_wire_guard_gate", "put_wire_guard_bridge", "delete_wire_guard_bridge",
	"set_wire_guard_offer", "add_wire_guard_peer", "rekey_wire_guard_peer", "approve_wire_guard_peer",
	"renew_wire_guard_peer", "revoke_wire_guard_peer", "rekey_wire_guard_bridge",
	// release 0.51 (plan 61 §10, question 515): the admin operations of the services, as proposals that a person
	// approves; the publication on a device has no tool of MCP
	"set_device_services", "put_service_offer", "put_service", "remove_service", "approve_service",
	// release 0.53 (plan 65 §3.5): only the end of the request of the reports of a service device (the guard rail)
	"set_service_reporting",
	"set_device_limit", // release 0.57 (plan 70 §10a): as set_idle_limit, a proposal that a person approves
	// release 0.58 (plan 73 §12): as put_k8s_cluster and create_token, proposals that a person approves
	"put_workload_class", "remove_workload_class", "create_workload_token", "revoke_workload_token",
	"set_workload_class_state",
	// plan 79 step b: the settings and the state of a gatekeeper, as proposals that an owner approves
	"set_gatekeeper", "pause_gatekeeper", "resume_gatekeeper", "revoke_gatekeeper",
	// plan 79 step d: the exemption of a device and the decision of the held entries, as proposals that a person approves
	"exempt_device", "decide_gatekeeper_hold",
}

// TestS287EachOperationClassified (SR-2026-12-13): each operation type of the state machine is either refused by the
// guard rail of MCP or in mcpProposable. A new operation type fails here until a person decides whether MCP may propose
// it (before the fix a new type was proposable by default, also through a rebase or a rollback).
func TestS287EachOperationClassified(t *testing.T) {
	op := &raftv1.Operation{}
	od := op.ProtoReflect().Descriptor().Oneofs().ByName("op")
	known := map[string]bool{}
	for _, n := range mcpProposable {
		known[n] = true
	}
	for i := range od.Fields().Len() {
		f := od.Fields().Get(i)
		m := op.ProtoReflect().New()
		m.Set(f, protoreflect.ValueOfMessage(m.NewField(f).Message()))
		refused := guardRail(m.Interface().(*raftv1.Operation)) != ""
		switch name := string(f.Name()); {
		case refused && known[name]:
			t.Errorf("%s is refused by the guard rail and in mcpProposable", name)
		case !refused && !known[name]:
			t.Errorf("the operation %s is not classified: add a case to guardRail (internal/mcp/guard.go) or add it to "+
				"mcpProposable (plan 55 §3)", name)
		}
		delete(known, string(f.Name()))
	}
	for n := range known {
		t.Errorf("mcpProposable has %s, which is not an operation", n)
	}
}

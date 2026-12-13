package mcp

import (
	"strings"
	"testing"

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
		admin.Op(&raftv1.SetScimToken{IdpId: "idp_1", TokenHash: []byte{1}}),
		admin.Op(&raftv1.SetDebugSession{DeviceId: "dev_1", UntilMs: 1}), admin.Op(&raftv1.SetDebugAllowed{Allowed: true}),
		admin.Op(&raftv1.SetBackupTarget{}), admin.Op(&raftv1.RemoveBackupTarget{}), admin.Op(&raftv1.CancelBackupTarget{}),
		admin.Op(&raftv1.SetBackupPolicy{}), admin.Op(&raftv1.SetBackupRecipients{}), admin.Op(&raftv1.SetBackupKeyHolder{}),
		admin.Op(&raftv1.AttestBackupKey{}), admin.Op(&raftv1.ConfirmAccessEntry{}),
		admin.Op(&raftv1.PutDocument{Type: "debug-grant", DebugGrant: &signv1.DebugGrant{Mcp: true}}), // S-285
	}
	for _, op := range refused {
		if guardRail(op) == "" {
			t.Errorf("MCP may propose %v", op)
		}
	}
	permitted := []*raftv1.Operation{
		admin.Op(&raftv1.CreateUser{Id: "usr_2", Login: "eve"}), admin.Op(&raftv1.RenameDevice{DeviceId: "dev_1"}),
		admin.Op(&raftv1.CreateToken{Id: "tok_1", Kind: "user"}), admin.Op(&raftv1.SetWebhook{Remove: true}),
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
	}{{"propose_change_rebase", map[string]any{"change_set": "chg_R"}}, {"propose_change_rollback", map[string]any{"revision": 6}}} {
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
	if out, isErr := cs.call(t, "propose_change_rebase", map[string]any{"change_set": "chg_I"}); !isErr ||
		!strings.Contains(out, "guard rail") || f.proposed != nil {
		t.Errorf("a rebase with a sealed client secret: %s", out)
	}
}

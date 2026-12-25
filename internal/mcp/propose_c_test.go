package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
)

// The tools of plan 55 step d, area C: policy and routing, changes and the network configuration, the debug mode
// (only smaller), the documents, the monitor.
var areaCTools = []string{"consent_export", "get_change_set", "list_proposers", "propose_audit_retention",
	"propose_change_rebase", "propose_change_rollback", "propose_config_manage", "propose_config_unmanage",
	"propose_debug_allowed_off", "propose_debug_session_off", "propose_document_enforce", "propose_document_put",
	"propose_document_require", "propose_document_retire", "propose_exit_node_remove", "propose_path_reports",
	"propose_proposer_revoke", "propose_rollout_continue", "propose_unmanaged_add", "propose_unmanaged_gate",
	"propose_unmanaged_renew", "propose_webhook_remove"}

// changeSetBody is the change set chg_C of the fake: a rename by alice, in conflict.
func changeSetBody(origin string, doc bool) []byte {
	cs := &raftv1.ChangeSet{Id: "chg_C", BaseRevision: 9, AuthorUserId: "usr_alice", Origin: origin, CreatedMs: 1,
		ExpiresMs: now.UnixMilli(), Operations: []*raftv1.Operation{admin.Op(&raftv1.RenameDevice{DeviceId: "dev_2",
			Name: "db2"})}}
	if doc {
		cs.DocumentHash, cs.DocumentTypes = []byte{0xab}, []string{"dns"}
	}
	b, _ := proto.Marshal(cs)
	return b
}

func (f *fake) ChangeSet(_ context.Context, id string) (*apiv1.GetChangeSetResponse, error) {
	if id == "chg_R" { // a change set with a guard rail of MCP (plan 55 §3): the roles of a user
		cs := &raftv1.ChangeSet{Id: id, BaseRevision: 9, AuthorUserId: "usr_alice", CreatedMs: 1, ExpiresMs: now.UnixMilli(),
			Operations: []*raftv1.Operation{admin.Op(&raftv1.SetUserRoles{UserId: "usr_alice", Roles: []string{"owner"}})}}
		b, _ := proto.Marshal(cs)
		return &apiv1.GetChangeSetResponse{ChangeSet: &signv1.Signed{Body: b},
			State: apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT}, f.auth()
	}
	if id == "chg_I" { // S-285: an IdP with a new sealed client secret (a secret of the CLI)
		cs := &raftv1.ChangeSet{Id: id, BaseRevision: 9, AuthorUserId: "usr_alice", CreatedMs: 1, ExpiresMs: now.UnixMilli(),
			Operations: []*raftv1.Operation{admin.Op(&raftv1.PutIdp{Id: "idp_1", Name: "corp",
				Clients: []*raftv1.IdpClient{{Kind: "web", ClientId: "m", Auth: "secret", SealedSecret: []byte{1, 2}}}})}}
		b, _ := proto.Marshal(cs)
		return &apiv1.GetChangeSetResponse{ChangeSet: &signv1.Signed{Body: b},
			State: apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT}, f.auth()
	}
	if id != "chg_C" && id != "chg_D" {
		return nil, errors.New("no change set " + id)
	}
	ap, _ := proto.Marshal(&raftv1.Approval{UserId: "usr_bob", Decision: raftv1.Approval_DECISION_APPROVE})
	return &apiv1.GetChangeSetResponse{ChangeSet: &signv1.Signed{Body: changeSetBody("", id == "chg_D")},
		State: apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT, Approvals: []*signv1.Signed{{Body: ap}},
		Effects: &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW}}, f.auth()
}

func (f *fake) Proposers(context.Context) ([]*apiv1.Proposer, error) {
	return []*apiv1.Proposer{{Id: "prp_01ARZ3NDEKTSV4RRFFQ69G5FAV", Name: "ci", Types: []string{"dns"}, CreatedBy: "alice",
		CreatedMs: 1, ExpiresMs: now.UnixMilli() + 1, RevokedMs: 0}}, f.auth()
}

// haltedRollout is the fake with a halted rollout.
type haltedRollout struct{ *fake }

func (h haltedRollout) Rollout(context.Context) (*apiv1.GetRolloutResponse, error) {
	return &apiv1.GetRolloutResponse{StartIndex: 7, State: "halted"}, nil
}

const testPubkey = "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n" +
	"-----END NEBULA X25519 PUBLIC KEY-----\n"

// TestAreaCTools (plan 55 §7): each proposal of area C makes the operations of its CLI command.
func TestAreaCTools(t *testing.T) {
	f := &fake{}
	cs := connect2(t, f, Options{})
	for name, c := range map[string]struct {
		args  map[string]any
		check func() bool
	}{
		"propose_policy": {map[string]any{"text": "allow from any to any icmp\n", "now": true}, func() bool {
			return len(f.proposed) == 2 && f.proposed[1].GetRolloutNow() != nil
		}},
		"propose_exit_node_remove": {map[string]any{"name": "eu-1"}, func() bool {
			return f.proposed[0].GetDeleteExitNode().GetId() == "exn_eu"
		}},
		"propose_exit_offer": {map[string]any{"group": "remote", "mode": "optional", "priority": 5}, func() bool {
			return f.proposed[0].GetSetExitOffer().GetPriority() == 5
		}},
		"propose_path_reports": {map[string]any{"on": true, "history_hours": 24}, func() bool {
			m := f.proposed[0].GetSetPathReports()
			return m.GetOn() && m.GetHistoryMs() == 24*3600_000
		}},
		"propose_unmanaged_gate": {map[string]any{"max_lifetime_days": 90}, func() bool {
			return f.proposed[0].GetSetUnmanagedClients().GetMaxLifetimeMs() == 90*24*3600_000
		}},
		"propose_unmanaged_add": {map[string]any{"name": "phone", "user": "alice", "pubkey": testPubkey}, func() bool {
			a, z := f.proposed[0].GetAddUnmanagedDevice(), f.proposed[1].GetAuthorizeUnmanagedCertificate()
			return a.GetName() == "phone" && a.GetOwnerUserId() == "usr_alice" && len(a.GetNebulaPubkey()) == 32 &&
				a.GetLifetimeMs() == 30*24*3600_000 && z.GetDeviceId() == a.GetDeviceId() && z.GetLifetimeMs() == a.GetLifetimeMs()
		}},
		"propose_unmanaged_renew": {map[string]any{"device": "db", "lifetime_days": 7}, func() bool {
			z := f.proposed[0].GetAuthorizeUnmanagedCertificate()
			return z.GetDeviceId() == "dev_2" && z.GetLifetimeMs() == 7*24*3600_000
		}},
		"propose_audit_retention": {map[string]any{"days": 400}, func() bool {
			return f.proposed[0].GetSetAuditRetention().GetRetentionMs() == 400*24*3600_000
		}},
		"propose_webhook_remove": {map[string]any{}, func() bool { return f.proposed[0].GetSetWebhook().GetRemove() }},
		"propose_change_rebase": {map[string]any{"change_set_id": "chg_C"}, func() bool {
			return f.proposed[0].GetRenameDevice().GetName() == "db2" && f.origin == "mcp: test client"
		}},
		"propose_change_rollback": {map[string]any{"revision": 5}, func() bool {
			return len(f.proposed) == 1 && f.proposed[0].GetRenameDevice().GetName() == "db" // the undo
		}},
		"propose_config_manage": {map[string]any{"types": []string{"policy"}, "only": []string{"ci"}}, func() bool {
			sc := f.proposed[0].GetSetManagedScopes().GetScopes()
			return len(sc) == 1 && sc[0].GetType() == "policy" && sc[0].GetProposerIds()[0] == "prp_01ARZ3NDEKTSV4RRFFQ69G5FAV"
		}},
		"propose_config_unmanage": {map[string]any{"types": []string{"dns"}}, func() bool {
			return f.proposed[0].GetSetManagedScopes() != nil && len(f.proposed[0].GetSetManagedScopes().GetScopes()) == 0
		}},
		"propose_proposer_revoke": {map[string]any{"proposer": "ci"}, func() bool {
			return f.proposed[0].GetRevokeProposer().GetProposerId() == "prp_01ARZ3NDEKTSV4RRFFQ69G5FAV"
		}},
		"propose_debug_session_off": {map[string]any{"device": "db"}, func() bool {
			m := f.proposed[0].GetSetDebugSession()
			return m.GetDeviceId() == "dev_2" && m.GetUntilMs() == 0 && !m.GetMcp()
		}},
		"propose_debug_allowed_off": {map[string]any{}, func() bool {
			return f.proposed[0].GetSetDebugAllowed() != nil && !f.proposed[0].GetSetDebugAllowed().GetAllowed()
		}},
		"propose_document_put": {map[string]any{"title": "Rules", "text": "Be nice.", "required": true}, func() bool {
			m := f.proposed[0].GetPutDocument()
			return strings.HasPrefix(m.GetDocumentId(), "doc_") && m.GetType() == "terms" && m.GetTarget() == "network" &&
				m.GetRequired() && m.GetGraceMs() > 0 && m.GetText() == "Be nice."
		}},
		"propose_document_require": {map[string]any{"document": "doc_1", "required": true, "grace_days": 14}, func() bool {
			m := f.proposed[0].GetSetDocumentRequired()
			return m.GetDocumentId() == "doc_1" && m.GetRequired() && m.GetGraceMs() == 14*24*3600_000
		}},
		"propose_document_retire": {map[string]any{"document": "doc_1"}, func() bool {
			return f.proposed[0].GetRetireDocument().GetDocumentId() == "doc_1"
		}},
		"propose_document_enforce": {map[string]any{"document": "doc_1"}, func() bool {
			return f.proposed[0].GetEnforceDocument().GetDocumentId() == "doc_1"
		}},
	} {
		f.proposed, f.origin = nil, ""
		out, isErr := call(t, cs, name, c.args)
		if isErr || !strings.Contains(out, `"change_set_id":"chg_NEW"`) || !c.check() {
			t.Errorf("%s: %s %v", name, out, f.proposed)
		}
		if f.origin != "mcp: test client" {
			t.Errorf("%s: origin %q", name, f.origin)
		}
	}
	// The next version of a document keeps the values that the call does not give (S-115).
	f.proposed = nil
	if out, isErr := call(t, cs, "propose_document_put", map[string]any{"id": "doc_1", "title": "Terms 2"}); isErr ||
		f.proposed[0].GetPutDocument().GetText() != "Rules." || f.proposed[0].GetPutDocument().GetTitle() != "Terms 2" {
		t.Errorf("the next version: %s %v", out, f.proposed)
	}
	// Plan 65 §5: the new limits of a debug grant (an MCP proposal is reviewed by a person).
	f.proposed = nil
	if out, isErr := call(t, cs, "propose_document_put", map[string]any{"type": "debug-grant", "title": "Kiosk",
		"scopes": []string{"state"}, "no_session_end": true, "no_user_end": true, "end": "2027-12-31"}); isErr ||
		!f.proposed[0].GetPutDocument().GetDebugGrant().GetNoSessionEnd() ||
		!f.proposed[0].GetPutDocument().GetDebugGrant().GetNoUserEnd() ||
		f.proposed[0].GetPutDocument().GetDebugGrant().GetEndMs() == 0 {
		t.Errorf("the new limits: %s %v", out, f.proposed)
	}
	// Plan 60 §4: an announcement with a CA certificate; a file that is not a certificate is refused before the
	// proposal.
	f.proposed = nil
	if out, isErr := call(t, cs, "propose_document_put", map[string]any{"type": "announcement", "title": "CA",
		"text": "Save it.", "attachments": []map[string]any{{"type": "ca-certificate", "label": "Root", "pem": testCAPEM(t)}}}); isErr ||
		len(f.proposed[0].GetPutDocument().GetAttachments()) != 1 ||
		f.proposed[0].GetPutDocument().GetAttachments()[0].GetLabel() != "Root" {
		t.Errorf("attachments: %s %v", out, f.proposed)
	}
	f.proposed = nil
	if out, isErr := call(t, cs, "propose_document_put", map[string]any{"type": "announcement", "title": "CA",
		"text": "Save it.", "attachments": []map[string]any{{"type": "ca-certificate", "pem": "not a certificate"}}}); !isErr ||
		f.proposed != nil {
		t.Errorf("a bad attachment: %s", out)
	}
	for name, args := range map[string]map[string]any{
		"propose_rollout_continue": {},                             // the fake rollout is not halted
		"propose_change_rebase":    {"change_set_id": "chg_D"},     // a document: plan and propose it again
		"propose_audit_retention":  {"days": 10},                   // at least 30 days
		"propose_unmanaged_add":    {"name": "x", "user": "alice"}, // no public key
		"propose_document_put":     {"title": "T"},                 // a new document of the type terms needs its text
		"propose_proposer_revoke":  {"proposer": "nobody"},
		"propose_config_manage":    {"types": []string{"bogus"}},
	} {
		f.proposed = nil
		if out, isErr := call(t, cs, name, args); !isErr || f.proposed != nil {
			t.Errorf("%s %v: not refused: %s", name, args, out)
		}
	}
	// A debug grant through MCP never permits the queries of MCP (plan 11: the guard rails of MCP).
	tools, _ := cs.ListTools(context.Background(), nil)
	for _, tool := range tools.Tools {
		if tool.Name == "propose_document_put" && strings.Contains(string(mustJSON(t, tool.InputSchema)), `"mcp"`) {
			t.Error("propose_document_put has the field mcp")
		}
	}
	cs2 := connect2(t, haltedRollout{f}, Options{})
	f.proposed = nil
	if out, isErr := call(t, cs2, "propose_rollout_continue", map[string]any{}); isErr ||
		f.proposed[0].GetContinueRollout().GetStartIndex() != 7 {
		t.Errorf("rollout continue: %s %v", out, f.proposed)
	}
}

// recordC records the arguments of the reads with new fields.
type recordC struct {
	*fake
	retired   bool
	version   uint32
	component string
}

func (r *recordC) Documents(ctx context.Context, retired bool) ([]*apiv1.DocumentSummary, error) {
	r.retired = retired
	return r.fake.Documents(ctx, retired)
}

func (r *recordC) DocumentStatus(ctx context.Context, id string, version uint32) (*apiv1.GetDocumentStatusResponse, error) {
	if version != 0 { // consent_export reads the current version
		r.version = version
	}
	return r.fake.DocumentStatus(ctx, id, version)
}

func (r *recordC) NodeLogs(ctx context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error {
	r.component = req.GetComponent()
	return r.fake.NodeLogs(ctx, id, req, fn)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestAreaCReads: get_change_set (change show), list_proposers, consent_export, consent_list_documents -retired,
// consent_status -version, tail_logs -component.
func TestAreaCReads(t *testing.T) {
	r := &recordC{fake: &fake{}}
	cs := connect2(t, r, Options{})
	for name, c := range map[string]struct {
		args  map[string]any
		parts []string
	}{
		"get_change_set": {map[string]any{"change_set_id": "chg_C"}, []string{`"state":"conflict"`, `"base_revision":9`,
			`"author_user_id":"usr_alice"`, `"approvals":["usr_bob"]`, `"risk":"low"`, `rename`, `db2`}},
		"list_proposers": {map[string]any{}, []string{`"name":"ci"`, `"types":["dns"]`, `"created_by":"alice"`,
			`"state":"active"`}},
		"consent_export":         {map[string]any{"document": "doc_1", "format": "csv"}, []string{"bob", "accept"}},
		"consent_list_documents": {map[string]any{"retired": true}, []string{`"id":"doc_1"`}},
		"consent_status":         {map[string]any{"document": "doc_1", "version": 1}, []string{`"login":"bob"`}},
		"tail_logs":              {map[string]any{"component": "raft"}, []string{"renewal refused"}},
	} {
		out, isErr := call(t, cs, name, c.args)
		for _, p := range c.parts {
			if isErr || !strings.Contains(out, p) {
				t.Errorf("%s: no %s in %s", name, p, out)
			}
		}
	}
	if !r.retired || r.version != 1 || r.component != "raft" {
		t.Errorf("the arguments: retired %v, version %d, component %q", r.retired, r.version, r.component)
	}
}

// testCAPEM is a CA certificate with the limits of plan 60 §3.3 (PEM).
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, overlay, _ := net.ParseCIDR("10.87.0.0/16")
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"home.internal"},
		PermittedIPRanges: []*net.IPNet{overlay}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestAttachmentsOnlyAfterTheAgentCheck (S-438): MCP shows the fields of an attachment only from the answer of the
// agent (plan 60 §3.4), never the fields of the certificate that the node gave.
func TestAttachmentsOnlyAfterTheAgentCheck(t *testing.T) {
	der, _ := pem.Decode([]byte(testCAPEM(t)))
	f := &fake{attDoc: &apiv1.Document{Id: "doc_A", Type: "announcement", Title: "Our CA", Version: 1,
		Attachments: []*signv1.Attachment{{Type: "ca-certificate", Label: "Web CA", Content: der.Bytes}}}}
	cs := connect2(t, f, Options{})
	for tool, args := range map[string]map[string]any{"consent_status": {"document": "doc_A"},
		"consent_list_documents": {}} {
		out, isErr := call(t, cs, tool, args)
		if isErr || !strings.Contains(out, `"label":"Web CA"`) || !strings.Contains(out, "not in the statement") ||
			strings.Contains(out, `"sha256"`) || strings.Contains(out, `"subject"`) ||
			strings.Contains(out, "home.internal") {
			t.Errorf("%s without the check of the agent: %s", tool, out)
		}
	}
	f.attCheck = &localv1.CheckAttachmentResponse{Type: "ca-certificate", Label: "Web CA", Subject: "CN=Checked",
		Fingerprint: "abcd", PermittedNames: []string{"checked.internal"}, SelfSigned: true,
		Notice: "Import it only for these web sites."}
	out, isErr := call(t, cs, "consent_status", map[string]any{"document": "doc_A"})
	for _, p := range []string{`"subject":"CN=Checked"`, `"sha256":"abcd"`, `"permitted_names":["checked.internal"]`,
		`"root":true`, "Import it only"} {
		if isErr || !strings.Contains(out, p) {
			t.Errorf("no %s in %s", p, out)
		}
	}
	if strings.Contains(out, "home.internal") {
		t.Errorf("the fields of the node: %s", out)
	}
}

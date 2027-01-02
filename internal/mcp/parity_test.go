package mcp

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// parityRoots are the messages of the read responses that the MCP tools show (plan 22, "Parity with the other
// frontends", question 348). The walk follows the fields into the messages of the API and of the agent socket.
var parityRoots = []proto.Message{
	&apiv1.WhoAmIResponse{}, &localv1.GetStatusResponse{}, &apiv1.Device{}, &apiv1.User{}, &apiv1.Group{},
	&apiv1.GetPolicyResponse{}, &apiv1.AuditEvent{}, &apiv1.Revision{},
	&apiv1.ListFeaturesResponse{}, &apiv1.GetChangeSetResponse{}, &apiv1.DNSRecord{}, &apiv1.DocumentSummary{},
	&apiv1.GetDocumentStatusResponse{}, &apiv1.Route{}, &apiv1.ListExitNodesResponse{}, &apiv1.ListSettingsResponse{},
	&apiv1.ListNodesResponse{}, &apiv1.ExplainReachabilityResponse{}, &apiv1.ListPathsResponse{},
	&apiv1.DebugSessionInfo{}, &apiv1.GetDebugAnswerResponse{}, &apiv1.Profile{}, &apiv1.GetRolloutResponse{},
	&apiv1.ListIdpsResponse{}, &apiv1.ListIdpGroupsResponse{}, &apiv1.GetScimStateResponse{}, &apiv1.EdgeAttachment{},
	&apiv1.ListAccessRequestsResponse{}, &apiv1.GetWebhookResponse{}, &apiv1.WaitingDocument{}, &apiv1.OwnCredential{},
	&apiv1.GetBackupStatusResponse{}, &apiv1.GetApprovalsResponse{}, &apiv1.ExportResponse{},
	&apiv1.PlanResponse{}, &apiv1.StatusResponse{},
	&apiv1.Proposer{},                // plan 55 §7: list_proposers
	&apiv1.ListK8SClustersResponse{}, // plan 56: list_k8s_clusters
	&apiv1.ListGatekeepersResponse{}, // plan 79: list_gatekeepers
}

// parityExceptions are the fields that MCP does not read, with the reason: a sensitive field (plan 22), or a field
// that MCP shows in another form. A field of the API that MCP does not read must be here (question 348).
var parityExceptions = map[string]string{
	"next_page_token": "the client library reads all pages",
	// Plan 47 §6.2, §6.3: only the version of one device has the content; it goes to the agent of that device
	// (ListGrants), not to the admin API that MCP reads.
	"Document.carrier":         "the version of one device: only its agent gets it",
	"BackupKeyState.challenge": "the code encrypted to a backup key: for its holder (the CLI)",
	"Document.locked_settings": "the version of one device: only its agent gets it",
	// Sensitive (plan 22).
	"IdpClientInfo.sealed_secret": "sensitive: the client secret, sealed to the credential key (has_secret only)",
	// In another form.
	"Effects.risk_class":              "admin.RiskName",
	"Effects.reachability_diff":       "admin.ReviewLines",
	"Effects.changed_hosts":           "admin.ReviewLines",
	"Effects.new_certificates":        "admin.ReviewLines",
	"Effects.effects_hash":            "the approval signs it; no frontend shows it",
	"Effects.second_owner":            "admin.ReviewLines (the warning of the owner rule)",
	"Effects.needs":                   "admin.ReviewLines (the requirement of the class, plan 50)",
	"Effects.guard":                   "admin.ReviewLines (only break-glass applies it, S-228)",
	"Effects.requirement":             "the same as Effects.needs (a text); MCP does not approve (S-171)",
	"GetChangeSetResponse.change_set": "admin.Decode (the operations, the author, the expiry)",
	"GetChangeSetResponse.approvals":  "admin.Decode (the approvals)",
	"GetDebugAnswerResponse.done":     "the client library waits until the answer is done",
	// Plan 65 §5: for the notification each day of the tray and the app; debug_admin_until has the session.
	"GetStatusResponse.debug_admin_start_ms": "the local clock of the first sight: for the daily notification",
	"GetStatusResponse.capture_until_ms":     "the local diagnostic capture: not in MCP (plan 75, question 644)",
	"PlanResponse.document":                  "the canonical form of the document of the caller (its hash is shown)",
	"PlanResponse.operations":                "the lines of the changes and the review show them",
	// Plan 66 §4: the effective identity of a proxy is in list_k8s_clusters (K8sPublication.identity).
	"Device.k8s_identity":       "list_k8s_clusters shows it for each publication",
	"Device.k8s_identity_waits": "list_k8s_clusters shows it for each publication",
}

// TestParity (question 348): MCP reads each field of the read responses, or the field is an exception with a
// reason. A new field of the API fails this test until it is a decision.
func TestParity(t *testing.T) {
	src := mcpSource(t)
	seen := map[protoreflect.FullName]protoreflect.MessageDescriptor{}
	var missing []string
	var walk func(md protoreflect.MessageDescriptor)
	walk = func(md protoreflect.MessageDescriptor) {
		pkg := string(md.ParentFile().Package())
		if seen[md.FullName()] != nil || (pkg != "magrathea.api.v1" && pkg != "magrathea.local.v1") {
			return
		}
		seen[md.FullName()] = md
		fs := md.Fields()
		for i := range fs.Len() {
			f := fs.Get(i)
			key := string(md.Name()) + "." + string(f.Name())
			_, ex := parityExceptions[key]
			_, exName := parityExceptions[string(f.Name())]
			if !ex && !exName && !strings.Contains(src, ".Get"+goCamelCase(string(f.Name()))+"()") {
				missing = append(missing, key)
			}
			if ex || f.Message() == nil {
				continue
			}
			walk(f.Message())
		}
	}
	for _, m := range parityRoots {
		walk(m.ProtoReflect().Descriptor())
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("MCP does not show %s: show it, or add it to parityExceptions with the reason (plan 22)", m)
	}
	for k := range parityExceptions {
		if strings.Contains(k, ".") && !exceptionUsed(k, seen) {
			t.Errorf("the exception %s is not a field of the walk", k)
		}
	}
}

// exceptionUsed reports whether the exception is a field of a message of the walk (a stale exception fails).
func exceptionUsed(k string, seen map[protoreflect.FullName]protoreflect.MessageDescriptor) bool {
	msg, field, _ := strings.Cut(k, ".")
	for n, md := range seen {
		if string(n.Name()) == msg && md.Fields().ByName(protoreflect.Name(field)) != nil {
			return true
		}
	}
	return false
}

// mcpSource is the Go source of the package without the tests.
func mcpSource(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}

// goCamelCase is the Go name of a proto field (as protoc-gen-go makes it).
func goCamelCase(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' && i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z':
		case c >= '0' && c <= '9':
			b = append(b, c)
		default:
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			b = append(b, c)
			for ; i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'; i++ {
				b = append(b, s[i+1])
			}
		}
	}
	return string(b)
}

// The read functions of release 0.36 in the fake. Values with "SECRET" must never come to the AI tool.
func (f *fake) Profiles(context.Context) ([]*apiv1.Profile, error) {
	return []*apiv1.Profile{{Id: "prf_1", Name: "servers", Groups: []string{"servers"}, ApprovalMode: "admin",
		IdleMs: -1, ConfirmMs: 0, DebugPermitted: true}}, f.auth()
}
func (f *fake) Rollout(context.Context) (*apiv1.GetRolloutResponse, error) {
	return &apiv1.GetRolloutResponse{StartIndex: 7, Revision: 12, State: "canary", StartedMs: now.UnixMilli(),
		Canaries: []*apiv1.Canary{{Name: "db", State: "healthy"}}, Held: 3}, f.auth()
}
func (f *fake) ListIdpsFull(context.Context) (*apiv1.ListIdpsResponse, error) {
	return &apiv1.ListIdpsResponse{IdentityRules: "rules", OidcRoleDevice: "role-waits", Idps: []*apiv1.Idp{{Id: "idp_1",
		Name: "corp", Issuer: "https://id.example", Clients: []*apiv1.IdpClientInfo{{Kind: "cli", ClientId: "mg",
			Auth: "pkce", HasSecret: true, SealedSecret: []byte("SECRET-sealed")}},
		Settings: &raftv1.IdpSettings{RefreshIntervalMs: 3600000}}}}, f.auth()
}
func (f *fake) IdpGroups(_ context.Context, idp string) (*apiv1.ListIdpGroupsResponse, error) {
	return &apiv1.ListIdpGroupsResponse{Candidates: []*apiv1.IdpValue{{Value: "eng", Users: 4}},
		Memberships: []*apiv1.RuleMembership{{Login: "bob", Group: "admins", State: "proposed"}}}, f.auth()
}
func (f *fake) ScimState(_ context.Context, idp string) (*apiv1.GetScimStateResponse, error) {
	return &apiv1.GetScimStateResponse{Token: true, Users: 9, Held: []*apiv1.ScimHeldUser{{Login: "carol"}}}, f.auth()
}
func (f *fake) Edges(context.Context) ([]*apiv1.EdgeAttachment, error) {
	return []*apiv1.EdgeAttachment{{PublicUrl: "https://edge.example", Spki: []byte{0xab, 0xcd}}}, f.auth()
}
func (f *fake) AccessRequests(context.Context) (*apiv1.ListAccessRequestsResponse, error) {
	return &apiv1.ListAccessRequestsResponse{RequestAccess: true, Requests: []*apiv1.AccessRequest{{Id: "req_1",
		Name: "phone", VerificationCode: "ABCD-1234", ClaimedName: "Dave Example", ClaimedEmail: "dave@example.org",
		State: "open"}}}, f.auth()
}
func (f *fake) Approvals(context.Context) (*apiv1.GetApprovalsResponse, error) {
	t := fsm.FloorTable()
	return &apiv1.GetApprovalsResponse{Active: t, Enabled: true}, nil
}

func (f *fake) BackupStatus(context.Context) (*apiv1.GetBackupStatusResponse, error) {
	return &apiv1.GetBackupStatusResponse{}, nil
}

func (f *fake) Webhook(context.Context) (*apiv1.GetWebhookResponse, error) {
	return &apiv1.GetWebhookResponse{Url: "https://hook.example/SECRET-token", Events: []string{"device.pending"},
		Waiting: 2, Sender: "n1"}, f.auth()
}
func (f *fake) Revision(_ context.Context, n uint64) (*apiv1.Revision, error) {
	// S-131 (SR-2026-12-05): the operations have personal data, sealed values and hashes.
	secret := []byte("SECRET")
	if n == 5 { // a revision whose undo is not a guard rail (plan 55 §3): propose_change_rollback
		return &apiv1.Revision{Number: n, Hash: []byte{1}, Reversible: true, Undo: []*raftv1.Operation{
			admin.Op(&raftv1.RenameDevice{DeviceId: "dev_2", Name: "db"})}}, f.auth()
	}
	return &apiv1.Revision{Number: n, Hash: []byte{1}, Reversible: true,
		Operations: []*raftv1.Operation{{Op: &raftv1.Operation_RenameDevice{RenameDevice: &raftv1.RenameDevice{
			DeviceId: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Name: "db2"}}},
			{Op: &raftv1.Operation_CreateUser{CreateUser: &raftv1.CreateUser{Id: "usr_1", Login: "dave",
				DisplayName: "Dave Example", Email: "dave@example.org"}}},
			{Op: &raftv1.Operation_SetWebhook{SetWebhook: &raftv1.SetWebhook{Url: "https://hook.example",
				SealedSecret: secret, SealedUrl: secret}}},
			{Op: &raftv1.Operation_CreateToken{CreateToken: &raftv1.CreateToken{Id: "tok_1", Hash: secret, Kind: "user"}}},
			{Op: &raftv1.Operation_PutIdp{PutIdp: &raftv1.PutIdp{Id: "idp_1", Name: "corp",
				Clients: []*raftv1.IdpClient{{Kind: "web", ClientId: "mg", SealedSecret: secret}}}}}},
		Undo: []*raftv1.Operation{{Op: &raftv1.Operation_SetWebhook{SetWebhook: &raftv1.SetWebhook{
			Url: "https://hook.example", SealedSecret: secret}}}}}, f.auth()
}
func (f *fake) Names(context.Context) admin.Names {
	return admin.Names{"dev_01ARZ3NDEKTSV4RRFFQ69G5FAV": "db", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV": "alice"}
}
func (f *fake) OwnDocuments(context.Context) ([]*apiv1.WaitingDocument, error) {
	return []*apiv1.WaitingDocument{{DocumentId: "doc_1", Title: "Terms", DeadlineMs: now.UnixMilli()}}, f.auth()
}
func (f *fake) OwnCredentials(context.Context) ([]*apiv1.OwnCredential, error) {
	return []*apiv1.OwnCredential{{Id: "cred_1", Type: "webauthn", Name: "yubikey"}}, f.auth()
}

// TestParityTools (question 348): the tools of release 0.36 show the information of the other frontends, and never
// the sensitive fields of plan 22 (the webhook URL, sealed secrets; names and email addresses without -show).
func TestParityTools(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	for _, c := range []struct {
		tool string
		args any
		want []string
	}{
		{"list_devices", nil, []string{`"agent_version":"0.35.1"`, `"key_protection":"tpm"`, `"always_on":true`}},
		{"list_profiles", nil, []string{`"name":"servers"`, `"idle_limit":"inherit"`, `"confirm_limit":"off"`}},
		{"get_rollout", nil, []string{`"state":"canary"`, `"held_hosts":3`, `"healthy"`}},
		{"list_idps", nil, []string{`"issuer":"https://id.example"`, `"has_secret":true`, `"refresh_interval_ms"`}},
		{"list_idp_groups", map[string]any{"idp": "corp"}, []string{`"value":"eng"`, `"state":"proposed"`}},
		{"get_scim_state", map[string]any{"idp": "corp"}, []string{`"token":true`, `"login":"carol"`}},
		{"list_edges", nil, []string{`"spki_pin":"abcd"`}},
		{"list_access_requests", nil, []string{`"verification_code":"ABCD-1234"`, `"request_access":true`}},
		{"get_webhook", nil, []string{`"set":true`, `"waiting":2`, `"sender_node":"n1"`}},
		{"get_revision", map[string]any{"number": 4}, []string{`db (dev_01ARZ3NDEKTSV4RRFFQ69G5FAV)`, `"hash":"01"`}},
		{"list_own_documents", nil, []string{`"title":"Terms"`, `"deadline"`}},
		{"list_own_credentials", nil, []string{`"name":"yubikey"`}},
		{"list_users", nil, []string{`"idp":"corp"`}}, // S-140: the key of the IdP account only with -show email
	} {
		out, isErr := call(t, cs, c.tool, c.args)
		if isErr {
			t.Errorf("%s: %s", c.tool, out)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %s in %s", c.tool, w, out)
			}
		}
		for _, bad := range []string{"SECRET", "U0VDUkVU", "Dave Example", "dave@example.org", "hook.example"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s shows the sensitive value %q: %s", c.tool, bad, out)
			}
		}
	}
	// With -show names,email the access requests have the claims of the person.
	cs = connect2(t, &fake{}, Options{Show: map[string]bool{"names": true, "email": true}})
	if out, _ := call(t, cs, "list_access_requests", nil); !strings.Contains(out, "Dave Example") ||
		!strings.Contains(out, "dave@example.org") {
		t.Errorf("-show names,email: %s", out)
	}
}

// TestRevisionShow (S-131): with -show names,email the operations of a revision show the display names and the
// e-mail addresses; the sealed values, the hashes and the URLs never.
func TestRevisionShow(t *testing.T) {
	cs := connect2(t, &fake{}, Options{Show: map[string]bool{"names": true, "email": true}})
	out, isErr := call(t, cs, "get_revision", map[string]any{"number": 4})
	if isErr || !strings.Contains(out, "Dave Example") || !strings.Contains(out, "dave@example.org") {
		t.Fatalf("with -show: %s", out)
	}
	for _, bad := range []string{"U0VDUkVU", "hook.example"} {
		if strings.Contains(out, bad) {
			t.Errorf("with -show: %q in %s", bad, out)
		}
	}
}

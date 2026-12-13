package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/encoding/protojson"
)

// areaBTools are the tools of plan 55 step d, area B (the IdPs, the edge and the access requests, the server nodes
// and the device features). test_identity_rules is only there with Options.RulesTest.
var areaBTools = []string{"get_idp_descriptor", "propose_access_approve", "propose_access_deny",
	"propose_access_requests", "propose_edge_attach", "propose_edge_detach", "propose_feature_enable",
	"propose_feature_hold", "propose_feature_settings", "propose_idp_local_credentials", "propose_idp_membership",
	"propose_idp_put", "propose_idp_remove", "propose_idp_scim_hold", "propose_idp_scim_token_remove",
	"propose_node_relay", "propose_node_routing", "propose_node_settings"}

func (f *fake) Idp(_ context.Context, name string) (*apiv1.Idp, error) {
	if name != "corp" {
		return nil, f.auth()
	}
	return &apiv1.Idp{Id: "idp_1", Name: "corp", Issuer: "https://id.example", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Settings: &raftv1.IdpSettings{RefreshIntervalMs: 3600000}}, f.auth()
}

// PutIdpOp is a simple form of admin.Client.PutIdpOp (which seals a client secret).
func (f *fake) PutIdpOp(ctx context.Context, spec admin.IdpSpec) (*raftv1.PutIdp, error) {
	old, err := f.Idp(ctx, spec.Name)
	if err != nil {
		return nil, err
	}
	op := &raftv1.PutIdp{Id: old.GetId(), Name: spec.Name, Issuer: spec.Issuer, Coupling: spec.Coupling,
		Settings: spec.Settings}
	if op.Id == "" {
		op.Id = "idp_new"
	}
	if op.Issuer == "" {
		op.Issuer = old.GetIssuer()
	}
	for _, c := range spec.Clients {
		if c.Secret != "" {
			return nil, errors.New("a secret in MCP")
		}
		op.Clients = append(op.Clients, &raftv1.IdpClient{Kind: c.Kind, ClientId: c.ClientID, Auth: "none"})
	}
	return op, nil
}

func (f *fake) RuleMembershipOp(_ context.Context, login, group string, approve bool) (*raftv1.DecideRuleMembership, error) {
	return &raftv1.DecideRuleMembership{UserId: "usr_" + login, GroupId: "grp_" + group, Approve: approve}, f.auth()
}

func (f *fake) AccessDecisionOp(_ context.Context, ref string, owner *admin.AccessOwner) (*raftv1.DecideAccessRequest, error) {
	if ref != "req_1" && ref != "phone" {
		return nil, errors.New("no open access request " + ref)
	}
	op := &raftv1.DecideAccessRequest{RequestId: "req_1", Approve: owner != nil}
	if owner != nil {
		op.Mode = owner.Mode
		if owner.User != "" {
			op.UserId = "usr_" + owner.User
		}
		op.NewUser = owner.NewUser
	}
	return op, f.auth()
}

func (f *fake) IdpDescriptor(_ context.Context, idp string, valid time.Duration) (string, error) {
	if idp != "corp" {
		return "", errors.New("no IdP " + idp)
	}
	return "MGJ1:descriptor-" + valid.String(), f.auth()
}

// lastOp is the JSON of the only operation of the last proposal.
func (f *fake) lastOp(t *testing.T) string {
	t.Helper()
	if len(f.proposed) != 1 {
		t.Fatalf("%d operations: %v", len(f.proposed), f.proposed)
	}
	b, _ := protojson.Marshal(f.proposed[0])
	return string(b)
}

type toolCase struct {
	tool string
	args map[string]any
	want string // a part of the JSON of the operation; "": an error
}

// session is a client session of the tests.
type session struct{ cs *mcp.ClientSession }

func (s session) call(t *testing.T, name string, args any) (string, bool) {
	t.Helper()
	return call(t, s.cs, name, args)
}

func runCases(t *testing.T, f *fake, cs session, cases []toolCase) {
	t.Helper()
	for _, c := range cases {
		f.proposed = nil
		out, isErr := cs.call(t, c.tool, c.args)
		if c.want == "" {
			if !isErr {
				t.Errorf("%s %v: no error: %s", c.tool, c.args, out)
			}
			continue
		}
		if isErr {
			t.Errorf("%s %v: %s", c.tool, c.args, out)
			continue
		}
		if op := f.lastOp(t); !strings.Contains(op, c.want) {
			t.Errorf("%s %v: %s, want %s", c.tool, c.args, op, c.want)
		}
	}
}

// TestAreaBIdp (plan 55 §7): the proposals of the IdPs; a new client secret stays out of MCP (plan 22).
func TestAreaBIdp(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "propose_idp_put", map[string]any{"name": "corp", "coupling": "session",
		"clients":  []map[string]any{{"kind": "browser", "client_id": "mg-browser"}},
		"settings": map[string]any{"refresh-interval": "30m", "max-idp-groups": "50"}})
	op := f.lastOp(t)
	if isErr || !strings.Contains(out, "chg_NEW") || !strings.Contains(op, `"id":"idp_1"`) ||
		!strings.Contains(op, `"coupling":"session"`) || !strings.Contains(op, `"clientId":"mg-browser"`) ||
		!strings.Contains(op, `"refreshIntervalMs":"1800000"`) || !strings.Contains(op, `"maxIdpGroups":50`) {
		t.Fatalf("idp put: %s %s", out, op)
	}
	runCases(t, f, cs, []toolCase{
		{"propose_idp_put", map[string]any{"name": "new"}, ""}, // a new IdP needs the issuer
		{"propose_idp_put", map[string]any{"name": "corp", "settings": map[string]any{"bogus": "1"}}, ""},
		{"propose_idp_put", map[string]any{"name": "corp", "clients": []map[string]any{{"kind": "other", "client_id": "x"}}}, ""},
		{"propose_idp_remove", map[string]any{"name": "corp"}, `"removeIdp":{"id":"idp_1"}`},
		{"propose_idp_remove", map[string]any{"name": "nope"}, ""},
		{"propose_idp_scim_token_remove", map[string]any{"idp": "corp"}, `"setScimToken":{"idpId":"idp_1","remove":true}`},
		{"propose_idp_scim_hold", map[string]any{"idp": "corp", "decision": "approve"}, `"decideScimHold":{"idpId":"idp_1","approve":true}`},
		{"propose_idp_scim_hold", map[string]any{"idp": "corp", "decision": "reject"}, `"decideScimHold":{"idpId":"idp_1"}`},
		{"propose_idp_scim_hold", map[string]any{"idp": "corp", "decision": "maybe"}, ""},
		{"propose_idp_local_credentials", map[string]any{"mode": "refused"}, `"setOidcLocalCredentials":{"mode":"refused"}`},
		{"propose_idp_local_credentials", map[string]any{"mode": "sometimes"}, ""},
		{"propose_idp_membership", map[string]any{"login": "bob", "group": "admins", "decision": "approve"},
			`"decideRuleMembership":{"userId":"usr_bob","groupId":"grp_admins","approve":true}`},
		{"propose_idp_membership", map[string]any{"login": "bob", "group": "admins", "decision": "yes"}, ""},
	})
	out, isErr = cs.call(t, "get_idp_descriptor", map[string]any{"idp": "corp", "valid": "30d"})
	if isErr || !strings.Contains(out, "MGJ1:descriptor-720h0m0s") {
		t.Errorf("descriptor: %s", out)
	}
	if out, isErr := cs.call(t, "get_idp_descriptor", map[string]any{"idp": "corp", "valid": "4000d"}); !isErr {
		t.Errorf("a descriptor of more than 3 years: %s", out)
	}
}

// TestAreaBRulesTest: test_identity_rules runs the rules of the network (or a draft) local, only with the function
// of the binary (CEL).
func TestAreaBRulesTest(t *testing.T) {
	var got []string
	o := Options{RulesTest: func(rules, idp string, claims map[string]any, login string) (string, error) {
		got = append(got, rules, idp, claims["sub"].(string), login)
		return "groups: eng\n", nil
	}}
	cs := session{connect2(t, &fake{}, o)}
	out, isErr := cs.call(t, "test_identity_rules", map[string]any{"idp": "corp", "claims": map[string]any{"sub": "u1"},
		"login": "dave"})
	if isErr || !strings.Contains(out, "groups: eng") || strings.Join(got, "|") != "rules|corp|u1|dave" {
		t.Errorf("rules test: %s %v", out, got)
	}
	got = nil
	cs.call(t, "test_identity_rules", map[string]any{"rules": "draft", "idp": "corp", "claims": map[string]any{"sub": "u1"}})
	if len(got) == 0 || got[0] != "draft" {
		t.Errorf("a draft: %v", got)
	}
	if names := toolNames(t, connect2(t, &fake{}, Options{})); strings.Contains(strings.Join(names, " "), "test_identity_rules") {
		t.Error("test_identity_rules without the function of the binary")
	}
}

// TestAreaBEdgeAccess: the edge and the access requests; a role of a new user is a guard rail (plan 55 §3).
func TestAreaBEdgeAccess(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	runCases(t, f, cs, []toolCase{
		{"propose_edge_attach", map[string]any{"public_url": "https://edge.example", "spki": "ab:cd" + strings.Repeat("00", 30)},
			`"setEdgeAttachment":{"publicUrl":"https://edge.example","spki":"q80AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`},
		{"propose_edge_attach", map[string]any{"public_url": "https://e", "spki": "abcd"}, ""},
		{"propose_edge_detach", map[string]any{"public_url": "https://edge.example"}, `"remove":true`},
		{"propose_access_requests", map[string]any{"on": true}, `"setRequestAccess":{"on":true}`},
		{"propose_access_deny", map[string]any{"request": "phone"}, `"decideAccessRequest":{"requestId":"req_1"}`},
		{"propose_access_approve", map[string]any{"request": "req_1", "user": "alice"}, `"userId":"usr_alice"`},
		{"propose_access_approve", map[string]any{"request": "req_1", "user": "alice"}, `"mode":"auto"`},
		{"propose_access_approve", map[string]any{"request": "req_1", "new_user": "dave", "display_name": "Dave"},
			`"newUser":{"login":"dave","displayName":"Dave"}`},
		{"propose_access_approve", map[string]any{"request": "req_1"}, ""},
		{"propose_access_approve", map[string]any{"request": "req_1", "user": "alice", "profile": "servers"}, ""},
		{"propose_access_approve", map[string]any{"request": "req_1", "new_user": "dave", "mode": "bogus"}, ""},
	})
	// A role of a new user: the input has no field for it (plan 55 §3); the schema refuses the field.
	if out, isErr := cs.call(t, "propose_access_approve", map[string]any{"request": "req_1", "new_user": "dave",
		"roles": []string{"admin"}}); !isErr {
		t.Errorf("a new user with a role: %s", out)
	}
}

// TestAreaBNodesFeatures: the relay and the routing of the server nodes, the settings of the cluster, the device
// features.
func TestAreaBNodesFeatures(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	runCases(t, f, cs, []toolCase{
		{"propose_node_relay", map[string]any{"node": "n1", "relay": true}, `"setNodeRelay":{"nodeId":"nod_1","relay":true}`},
		{"propose_node_relay", map[string]any{"node": "nx", "relay": true}, ""},
		{"propose_node_routing", map[string]any{"enabled": true}, `"setNodeRouting":{"enabled":true}`},
		{"propose_node_settings", map[string]any{"target": 5}, `"setVoterSettings":{"management":"automatic","target":5}`},
		{"propose_node_settings", map[string]any{"target": 4}, ""},
		{"propose_node_settings", map[string]any{}, ""},
		{"propose_node_settings", map[string]any{"max_staleness": "5m"}, ""},
		{"propose_feature_settings", map[string]any{"quota_percent": 80}, `"setDeviceFeatureSettings":{"quotaPercent":80}`},
		{"propose_feature_settings", map[string]any{}, ""},
		{"propose_feature_settings", map[string]any{"grace": "soon"}, ""},
		{"propose_feature_settings", map[string]any{"quota_percent": 20}, ""},
		{"propose_feature_hold", map[string]any{"feature": "device/x", "hold": true}, `"holdDeviceFeature":{"feature":"device/x","hold":true}`},
		{"propose_feature_enable", map[string]any{"feature": "device/x"}, `"enableDeviceFeature":{"feature":"device/x"}`},
		{"propose_feature_enable", map[string]any{"feature": "cmd/39/1"}, ""},
	})
	f.proposed = nil
	if out, isErr := cs.call(t, "propose_node_settings", map[string]any{"max_staleness": "2h", "otlp": "off"}); isErr ||
		len(f.proposed) != 2 || f.proposed[0].GetSetReplicaStaleness().GetMaxStalenessMs() != 7200000 ||
		f.proposed[1].GetSetTelemetryExport() == nil {
		t.Errorf("node settings: %s %v", out, f.proposed)
	}
}

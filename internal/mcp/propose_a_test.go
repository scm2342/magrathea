package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// areaATools are the tools of plan 55 step d, area A (devices, users, groups, profiles, tokens, invitations).
var areaATools = []string{"get_invitation", "propose_device_activate", "propose_device_confirm_oidc",
	"propose_device_idle", "propose_device_presence", "propose_device_settings", "propose_device_suspend",
	"propose_group_create", "propose_group_idle", "propose_group_idp", "propose_device_limit", "propose_user_device_limit", "propose_idle_defaults", "propose_profile_idle", "propose_profile_put",
	"propose_user_create", "propose_user_disable", "propose_user_enable", "propose_user_idle", "propose_user_idp",
	"propose_user_remove", "propose_user_remove_credentials"}

func (f *fake) IdpDescriptor(_ context.Context, idp string, valid time.Duration) (string, error) {
	if idp != "corp" {
		return "", errors.New("no IdP " + idp)
	}
	f.valid = valid
	body, err := proto.Marshal(&signv1.Descriptor{Version: 1}) // a descriptor without a token (not signed: a fake)
	if err != nil {
		return "", err
	}
	text, err := joindesc.EncodeText(&signv1.SignedDescriptor{Body: &signv1.Signed{Body: body}})
	if err != nil {
		return "", err
	}
	return text, f.auth()
}

func (f *fake) LinkUserIdpOp(_ context.Context, login, idp, key string) (*raftv1.SetUserIdp, error) {
	return &raftv1.SetUserIdp{UserId: "usr_" + login, IdpId: idp, IdpKey: key}, f.auth()
}

func (f *fake) GroupIdpOp(_ context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error) {
	return &raftv1.SetGroupIdp{GroupId: "grp_" + group, IdpId: idp, IdpValue: value}, f.auth()
}

func (f *fake) RemoveLocalCredentialsOp(_ context.Context, login string) (*raftv1.RemoveLocalCredentials, error) {
	return &raftv1.RemoveLocalCredentials{UserId: "usr_" + login}, f.auth()
}

// proposedJSON is the operations of the last proposal as JSON (for the checks of the tests).
func (f *fake) proposedJSON(t *testing.T) string {
	t.Helper()
	var out []string
	for _, op := range f.proposed {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(op)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return strings.Join(out, "\n")
}

// TestProposeAreaA (plan 55 §7): the proposals of devices, users, groups and profiles give the operations of the CLI;
// a user with a role is refused (§3: the roles are a guard rail).
func TestProposeAreaA(t *testing.T) {
	f := &fake{groups: []*apiv1.Group{{Id: "grp_web", Name: "web", IdleMs: -1, ConfirmMs: -1}}}
	cs := connect2(t, f, Options{})
	for _, c := range []struct {
		tool string
		args map[string]any
		want []string
	}{
		{"propose_device_suspend", map[string]any{"device": "db"}, []string{`"device_id":"dev_2"`, `"state":"suspended"`}},
		{"propose_device_activate", map[string]any{"device": "db"}, []string{`"device_id":"dev_2"`, `"state":"active"`}},
		{"propose_device_confirm_oidc", map[string]any{"device": "db"}, []string{`"confirm_oidc_device"`, `"device_id":"dev_2"`}},
		{"propose_device_idle", map[string]any{"device": "db", "idle": "60d"},
			[]string{`"subject_id":"dev_2"`, `"idle_ms":"5184000000"`}},
		{"propose_user_idle", map[string]any{"user": "alice", "confirm": "inherit"},
			[]string{`"subject_id":"usr_alice"`, `"confirm_ms":"-1"`}},
		{"propose_group_idle", map[string]any{"group": "web", "confirm": "8h"},
			[]string{`"subject_id":"grp_web"`, `"confirm_ms":"28800000"`, `"idle_ms":"-1"`}},
		{"propose_profile_idle", map[string]any{"profile": "servers", "idle": "inherit"},
			[]string{`"subject_id":"prf_servers"`}},
		{"propose_idle_defaults", map[string]any{"user_devices": "30d"},
			[]string{`"set_network_idle"`, `"idle_user_ms":"2592000000"`}},
		{"propose_device_limit", map[string]any{"limit": "30"}, []string{`"set_device_limit"`, `"max":"30"`}},
		{"propose_user_device_limit", map[string]any{"user": "alice", "limit": "inherit"},
			[]string{`"user_id":"usr_alice"`, `"max":"-1"`}},
		{"propose_device_presence", map[string]any{"on": false}, []string{`"set_presence":{}`}},
		{"propose_device_settings", map[string]any{"restricted": "14d", "restricted_for_users": "on"},
			[]string{`"restricted_ms":"1209600000"`, `"restricted_for_users":true`}},
		{"propose_user_create", map[string]any{"user": "bob", "name": "Bob"},
			[]string{`"create_user"`, `"login":"bob"`, `"display_name":"Bob"`, `"id":"usr_1"`}},
		{"propose_user_create", map[string]any{"user": "carol"}, []string{`"login":"carol"`, `"display_name":"carol"`}},
		{"propose_user_disable", map[string]any{"user": "alice"}, []string{`"user_id":"usr_alice"`, `"state":"disabled"`}},
		{"propose_user_enable", map[string]any{"user": "alice"}, []string{`"user_id":"usr_alice"`, `"state":"active"`}},
		{"propose_user_remove", map[string]any{"user": "alice"}, []string{`"remove_user"`, `"user_id":"usr_alice"`}},
		{"propose_user_idp", map[string]any{"user": "alice", "idp": "corp", "key": "alice@example.org"},
			[]string{`"set_user_idp"`, `"idp_key":"alice@example.org"`}},
		{"propose_user_remove_credentials", map[string]any{"user": "alice"},
			[]string{`"remove_local_credentials"`, `"user_id":"usr_alice"`}},
		{"propose_group_create", map[string]any{"name": "web"}, []string{`"create_group"`, `"id":"grp_1"`, `"name":"web"`}},
		{"propose_group_idp", map[string]any{"group": "web", "idp": "corp", "value": "web-team", "approve": true},
			[]string{`"set_group_idp"`, `"idp_value":"web-team"`, `"approve":true`}},
		{"propose_profile_put", map[string]any{"name": "servers", "groups": []string{"web"}, "outage_budget": "48h",
			"strict_outbound": true}, []string{`"put_profile"`, `"id":"prf_servers"`, `"outage_budget_ms":"172800000"`,
			`"bootstrap_lifetime_ms":"7776000000"`, `"approval_mode":"auto"`, `"group_ids":["grp_web"]`,
			`"strict_outbound":true`}},
		{"propose_profile_put", map[string]any{"name": "laptops", "mode": "approval"},
			[]string{`"id":"prf_1"`, `"name":"laptops"`, `"approval_mode":"approval"`}},
	} {
		f.proposed = nil
		out, isErr := call(t, cs, c.tool, c.args)
		if isErr || !strings.Contains(out, `"change_set_id":"chg_NEW"`) {
			t.Errorf("%s %v: %s", c.tool, c.args, out)
			continue
		}
		got := f.proposedJSON(t)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s %v: the operation has no %s:\n%s", c.tool, c.args, w, got)
			}
		}
	}
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"propose_user_create", map[string]any{"user": "eve", "roles": []string{"owner"}}, ""},
		{"propose_device_idle", map[string]any{"device": "db"}, "idle, confirm or both"},
		{"propose_device_settings", map[string]any{"restricted_for_users": "maybe"}, "enum"},
		{"propose_idle_defaults", map[string]any{"user_devices": "inherit"}, ""},
		{"propose_user_idp", map[string]any{"user": "alice", "idp": "corp"}, "both"},
	} {
		f.proposed = nil
		out, isErr := call(t, cs, c.tool, c.args)
		if !isErr || f.proposed != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s %v: not refused: %s", c.tool, c.args, out)
		}
	}
}

// TestJoinTokenLimits (plan 55 §7): propose_join_token has the address of -ip4 (single use only), no limit of the
// uses, and the validity of the CLI.
func TestJoinTokenLimits(t *testing.T) {
	f := &fake{}
	cs := connect2(t, f, Options{})
	if out, isErr := call(t, cs, "propose_join_token", map[string]any{"profile": "servers", "ip4": "10.87.0.40",
		"valid_hours": 720, "mode": "auto-restricted"}); isErr || f.token.GetIp4() != "10.87.0.40" ||
		f.valid != 720*time.Hour || f.token.GetApprovalMode() != "auto-restricted" {
		t.Fatalf("ip4: %s %+v %v", out, f.token, f.valid)
	}
	if _, isErr := call(t, cs, "propose_join_token", map[string]any{"profile": "servers", "unlimited_uses": true}); isErr ||
		f.token.GetMaxUses() != 0 {
		t.Fatalf("no limit: %+v", f.token)
	}
	if out, isErr := call(t, cs, "propose_join_token", map[string]any{"profile": "servers", "ip4": "10.87.0.40",
		"uses": 2}); !isErr || !strings.Contains(out, "single-use") {
		t.Errorf("ip4 with 2 uses: %s", out)
	}
	if out, isErr := call(t, cs, "propose_join_token", map[string]any{"profile": "servers", "ip4": "nope"}); !isErr {
		t.Errorf("a bad address: %s", out)
	}
}

// TestGetInvitation (plan 55 §7): the invitation without a token: the link of the edge, or the join descriptor of an
// IdP (not a secret).
func TestGetInvitation(t *testing.T) {
	f := &fake{}
	cs := connect2(t, f, Options{})
	out, isErr := call(t, cs, "get_invitation", map[string]any{})
	if isErr || !strings.Contains(out, "/j") || !strings.Contains(out, "not a secret") {
		t.Fatalf("edge: %s", out)
	}
	out, isErr = call(t, cs, "get_invitation", map[string]any{"idp": "corp", "valid_days": 30})
	if isErr || !strings.Contains(out, "https://edge.example/j") || f.valid != 30*24*time.Hour {
		t.Fatalf("idp: %s %v", out, f.valid)
	}
}

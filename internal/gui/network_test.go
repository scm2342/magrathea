package gui

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
)

func (f *fake) NewID(prefix string) (string, error) { return prefix + "_new", nil }

func (f *fake) DNSRecords(context.Context) (string, []*apiv1.DNSRecord, error) {
	return "home.internal", []*apiv1.DNSRecord{
		{Id: "dns_git", Name: "gitlab", Type: "CNAME", Value: "db.home.internal", TtlS: 300},
		{Id: "dns_db", Name: "db", Type: "A", Value: "10.87.0.40", TtlS: 60, Hides: "db"},
	}, nil
}

// TestDNSPage (release 0.16, question 157): the admin records of the zone; add and remove show the review and
// submit the operations of the CLI.
func TestDNSPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/dns", nil, nil).Body.String()
	for _, want := range []string{"Zone home.internal", "gitlab", "db.home.internal", "hides the automatic name db",
		`action="/dns"`, `/dns/dns_git/remove`} {
		if !strings.Contains(body, want) {
			t.Errorf("the DNS page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/dns", url.Values{"name": {"wiki"}, "type": {"cname"}, "value": {"web.home.internal"},
		"ttl": {"120"}}, nil))
	if op := e.f.lastOp().GetPutDnsRecord(); op.GetId() != "dns_new" || op.GetName() != "wiki" || op.GetType() != "CNAME" ||
		op.GetValue() != "web.home.internal" || op.GetTtlS() != 120 {
		t.Fatalf("add: %v", e.f.lastOp())
	}
	for _, bad := range []url.Values{
		{"name": {"x"}, "type": {"MX"}, "value": {"y"}, "ttl": {"300"}},
		{"name": {""}, "type": {"A"}, "value": {"10.0.0.1"}, "ttl": {"300"}},
		{"name": {"x"}, "type": {"A"}, "value": {"10.0.0.1"}, "ttl": {"soon"}},
	} {
		if w := e.req("POST", "/dns", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad record %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/dns/dns_git/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetDeleteDnsRecord(); op.GetId() != "dns_git" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}

func (f *fake) Routes(context.Context) ([]*apiv1.Route, error) {
	return []*apiv1.Route{{Id: "rte_office", Name: "office", Cidrs: []string{"192.168.2.0/24"},
		Gateways: []*apiv1.RouteGatewayInfo{{DeviceId: "dev_laptop", DeviceName: "laptop", Weight: 2, State: "active"}}}}, nil
}

// TestRoutesPage (release 0.16): the routes with their gateways; add, change (the gateways of the form are the
// complete list; a server node as a gateway) and remove.
func TestRoutesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/routes", nil, nil).Body.String()
	for _, want := range []string{"office", "192.168.2.0/24", "laptop (weight 2, active)", `value="laptop:2"`,
		`<datalist id="hosts">`, `/routes/rte_office/remove`} {
		if !strings.Contains(body, want) {
			t.Errorf("the routes page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/routes", url.Values{"name": {"lab"}, "cidrs": {"10.1.0.0/16, 10.2.0.0/16"},
		"gateways": {"n1, laptop:3"}, "routed": {"on"}}, nil))
	op := e.f.lastOp().GetPutRoute()
	if op.GetId() != "rte_new" || op.GetName() != "lab" || strings.Join(op.GetCidrs(), " ") != "10.1.0.0/16 10.2.0.0/16" ||
		!op.GetRouted() || op.GetSiteConnections() || len(op.GetGateways()) != 2 || op.GetGateways()[0].GetNodeId() != "nod_n1" ||
		op.GetGateways()[1].GetDeviceId() != "dev_laptop" || op.GetGateways()[1].GetWeight() != 3 {
		t.Fatalf("add: %v", op)
	}
	e.apply(e.req("POST", "/routes", url.Values{"name": {"office"}, "cidrs": {"192.168.2.0/24"}, "gateways": {""},
		"site": {"on"}}, nil))
	if op := e.f.lastOp().GetPutRoute(); op.GetId() != "rte_office" || len(op.GetGateways()) != 0 || !op.GetSiteConnections() {
		t.Fatalf("change: %v", op)
	}
	for _, bad := range []url.Values{{"name": {"x"}, "cidrs": {""}}, {"name": {"x"}, "cidrs": {"10.0.0.0/8"}, "gateways": {"nope"}},
		{"name": {"x"}, "cidrs": {"10.0.0.0/8"}, "gateways": {"laptop:0"}}} {
		if w := e.req("POST", "/routes", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad route %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/routes/rte_office/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetDeleteRoute(); op.GetId() != "rte_office" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}

func (f *fake) ExitNodes(context.Context) (*apiv1.ListExitNodesResponse, error) {
	return &apiv1.ListExitNodesResponse{
		ExitNodes: []*apiv1.ExitNode{{Id: "exn_home", Name: "home", DeviceId: "dev_laptop", DeviceName: "laptop", State: "active"}},
		Offers: []*apiv1.ExitOfferInfo{{TargetKind: "group", TargetId: "grp_dev", TargetName: "dev", Mode: "optional",
			ExitNodes: []string{"home"}, KillSwitch: "default", Priority: 5}},
	}, nil
}

func (f *fake) Profiles(context.Context) ([]*apiv1.Profile, error) {
	return []*apiv1.Profile{{Id: "prf_servers", Name: "servers"}}, nil
}

// TestExitsPage (release 0.16): the exit nodes and the offers; add, change and remove an exit node; set, change
// (the priority stays in the form) and clear an offer.
func TestExitsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/exits", nil, nil).Body.String()
	for _, want := range []string{"exit node on a device", "offer of the group", "optional: home, kill switch default, priority 5",
		`value="5"`, "<option selected>optional</option>", `<datalist id="exits">`, `<datalist id="profiles">`,
		"/exits/exn_home/remove"} {
		if !strings.Contains(body, want) {
			t.Errorf("the exits page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/exits", url.Values{"name": {"dc"}, "host": {"n1"}}, nil))
	if op := e.f.lastOp().GetPutExitNode(); op.GetId() != "exn_new" || op.GetName() != "dc" || op.GetNodeId() != "nod_n1" {
		t.Fatalf("add an exit node: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/exits", url.Values{"name": {"home"}, "host": {"phone"}}, nil))
	if op := e.f.lastOp().GetPutExitNode(); op.GetId() != "exn_home" || op.GetDeviceId() != "dev_phone" {
		t.Fatalf("change an exit node: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/offers", url.Values{"kind": {"profile"}, "target": {"servers"}, "mode": {"required"},
		"exits": {"home"}, "kill": {"on"}, "block": {"on"}, "priority": {"3"}}, nil))
	op := e.f.lastOp().GetSetExitOffer()
	if op.GetTargetKind() != "profile" || op.GetTargetId() != "prf_servers" || op.GetMode() != "required" ||
		strings.Join(op.GetExitNodeIds(), ",") != "exn_home" || op.GetKillSwitch() != "on" || !op.GetBlockLocalNetwork() ||
		op.GetPriority() != 3 || op.GetClear() {
		t.Fatalf("set an offer: %v", op)
	}
	e.apply(e.req("POST", "/offers", url.Values{"kind": {"group"}, "target": {"dev"}, "clear": {"on"}}, nil))
	if op := e.f.lastOp().GetSetExitOffer(); !op.GetClear() || op.GetTargetId() != "grp_dev" || op.GetMode() != "" {
		t.Fatalf("clear an offer: %v", e.f.lastOp())
	}
	for _, bad := range []url.Values{
		{"kind": {"user"}, "target": {"x"}, "mode": {"off"}},
		{"kind": {"group"}, "target": {"dev"}, "mode": {"always"}},
		{"kind": {"group"}, "target": {"nope"}, "mode": {"off"}},
		{"kind": {"group"}, "target": {"dev"}, "mode": {"optional"}, "exits": {"nope"}},
	} {
		if w := e.req("POST", "/offers", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad offer %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/exits/exn_home/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetDeleteExitNode(); op.GetId() != "exn_home" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}

func (f *fake) NewJoinToken(tok *raftv1.CreateToken, valid time.Duration) (string, error) {
	tok.Id, tok.Hash, tok.ExpiresMs = "tok_new", []byte("hash"), f.now().Add(valid).UnixMilli()
	return "token-value", nil
}

func (f *fake) JoinDescriptorWait(_ context.Context, token string) (string, string, error) {
	f.record("join " + token)
	return "MGJ1:TEST", "", nil
}

func (f *fake) ReplacedDevice(ctx context.Context, ref string) (*apiv1.Device, error) {
	hosts, _ := f.Hosts(ctx)
	for _, d := range hosts {
		if d.GetName() == ref || d.GetId() == ref {
			return d, nil
		}
	}
	return nil, fmt.Errorf("no device %q", ref)
}

// TestProfilesPage (release 0.16): the profiles with their edit forms; a profile with all fields; a join token with
// the options of token create (profile or user, mode, uses, validity, a fixed address, a replaced device), and its
// join text after the apply.
func TestProfilesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/profiles", nil, nil).Body.String()
	for _, want := range []string{"servers", "Make a join token", "Add a profile", `<datalist id="targets">`,
		`value="24h"`, `value="90d"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the profiles page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/profiles", url.Values{"name": {"servers"}, "budget": {"72h"}, "boot": {"30d"},
		"mode": {"holding"}, "groups": {"db,dev"}, "rotation": {""}, "strict": {"on"}}, nil))
	if op := e.f.lastOp().GetPutProfile(); op.GetId() != "prf_servers" || op.GetOutageBudgetMs() != (72*time.Hour).Milliseconds() ||
		op.GetBootstrapLifetimeMs() != (30*24*time.Hour).Milliseconds() || op.GetApprovalMode() != "holding" ||
		strings.Join(op.GetGroupIds(), ",") != "grp_db,grp_dev" || !op.GetStrictOutbound() || op.GetKeyRotationMs() != 0 {
		t.Fatalf("change a profile: %v", op)
	}
	for _, bad := range []url.Values{{"name": {"x"}, "budget": {"soon"}, "mode": {"auto"}},
		{"name": {"x"}, "mode": {"never"}}, {"name": {"x"}, "mode": {"auto"}, "groups": {"nope"}}} {
		if w := e.req("POST", "/profiles", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad profile %v: %s", bad, w.Header().Get("Location"))
		}
	}

	// A token for the profile, with a fixed address: the join text after the apply.
	w := e.req("POST", "/tokens", url.Values{"kind": {"profile"}, "target": {"servers"}, "mode": {"auto"}, "uses": {"1"},
		"valid": {"7d"}, "ip4": {"10.87.0.30"}}, nil)
	loc := w.Header().Get("Location")
	e.apply(w)
	op := e.f.lastOp().GetCreateToken()
	if op.GetId() != "tok_new" || op.GetKind() != "profile" || op.GetProfileId() != "prf_servers" || op.GetMaxUses() != 1 ||
		op.GetIp4() != "10.87.0.30" || op.GetExpiresMs() != e.now.Add(7*24*time.Hour).UnixMilli() {
		t.Fatalf("token: %v", op)
	}
	done := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(done, "MGJ1:TEST") || !strings.Contains(done, "A join token for the profile servers, 1 use, valid 7 days, address 10.87.0.30") ||
		!strings.Contains(done, `href="/profiles">Back`) || !e.f.called("join token-value") {
		t.Errorf("the result of the token:\n%s", done)
	}
	if f := e.req("GET", loc+"/join", nil, nil); f.Code != 200 || !strings.Contains(f.Header().Get("Content-Disposition"), "join-") {
		t.Errorf("join file: %d %s", f.Code, f.Header().Get("Content-Disposition"))
	}
	// A token that replaces a device: it revokes the active device in the same change set.
	e.apply(e.req("POST", "/tokens", url.Values{"replace": {"laptop"}, "mode": {"auto"}, "uses": {"1"}, "valid": {"24h"}}, nil))
	if n := len(e.f.ops); n < 2 || e.f.ops[n-2].GetSetDeviceState().GetDeviceId() != "dev_laptop" ||
		e.f.ops[n-1].GetCreateToken().GetReplacesDeviceId() != "dev_laptop" {
		t.Fatalf("replace: %v", e.f.ops)
	}
	for _, bad := range []url.Values{
		{"kind": {"user"}, "target": {"carol"}, "mode": {"auto"}},
		{"kind": {"profile"}, "target": {"servers"}, "mode": {"auto"}, "valid": {"0s"}},
		{"replace": {"laptop"}, "mode": {"auto"}, "uses": {"2"}},
		{"kind": {"profile"}, "target": {"servers"}, "mode": {"maybe"}},
	} {
		if w := e.req("POST", "/tokens", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad token %v: %s", bad, w.Header().Get("Location"))
		}
	}
}

// TestUsersPage (release 0.16): add a user with roles; set the roles of a user (the form has the current roles).
func TestUsersPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/users", nil, nil).Body.String()
	for _, want := range []string{"Add a user", `name="role-owner" checked`, `/users/usr_bob/roles`} {
		if !strings.Contains(body, want) {
			t.Errorf("the users page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/users", url.Values{"login": {"carol"}, "name": {"Carol"}, "role-approver": {"on"},
		"role-viewer": {"on"}}, nil))
	if op := e.f.lastOp().GetCreateUser(); op.GetId() != "usr_new" || op.GetLogin() != "carol" || op.GetDisplayName() != "Carol" ||
		strings.Join(op.GetRoles(), ",") != "approver,viewer" {
		t.Fatalf("add: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/users", url.Values{"login": {" "}}, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
		t.Error("a user without a login")
	}
	e.apply(e.req("POST", "/users/usr_bob/roles", url.Values{"role-admin": {"on"}}, nil))
	if op := e.f.lastOp().GetSetUserRoles(); op.GetUserId() != "usr_bob" || strings.Join(op.GetRoles(), ",") != "admin" {
		t.Fatalf("roles: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/users/usr_bob/roles", url.Values{}, nil))
	if op := e.f.lastOp().GetSetUserRoles(); len(op.GetRoles()) != 0 {
		t.Fatalf("no roles: %v", e.f.lastOp())
	}
}

func (f *fake) Settings(_ context.Context, device string) (*apiv1.ListSettingsResponse, error) {
	resp := &apiv1.ListSettingsResponse{Entries: []*apiv1.SettingEntry{
		{Layer: "network", Key: "dns.mode", Value: `"split"`, Rule: "advanced"},
		{Layer: "group", TargetId: "grp_dev", TargetName: "dev", Key: "dns.servers", Value: `["10.0.0.53","10.0.0.54"]`, Priority: 2},
	}}
	if device != "" {
		resp.Effective = []*apiv1.Setting{{Key: "dns.mode", Value: `"split"`, Rule: "advanced", Source: "network"}}
		resp.Conflicts = []string{"dns.servers: two groups"}
	}
	return resp, nil
}

// TestSettingsPage (release 0.16): the entries of the layers; set a value and a rule in a layer (a list value from
// text); change and remove an entry; the effective settings of a device.
func TestSettingsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/settings?device=laptop", nil, nil).Body.String()
	for _, want := range []string{"group dev (priority 2)", "10.0.0.53,10.0.0.54", `<option value="dns.mode"`,
		"dns.mode: split (rule advanced; from network)", "Conflict: dns.servers: two groups", `<option selected>advanced</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the settings page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/settings", url.Values{"layer": {"group"}, "target": {"db"}, "priority": {"5"},
		"key": {"dns.servers"}, "value": {"10.1.0.53, 10.1.0.54"}, "rule": {"locked"}}, nil))
	op := e.f.lastOp().GetSetSetting()
	if op.GetLayer() != "group" || op.GetTargetId() != "grp_db" || op.GetPriority() != 5 || op.GetKey() != "dns.servers" ||
		op.GetValue() != `["10.1.0.53","10.1.0.54"]` || op.GetRule() != "locked" {
		t.Fatalf("set: %v", op)
	}
	e.apply(e.req("POST", "/settings", url.Values{"layer": {"device"}, "target": {"laptop"}, "key": {"dns.mode"},
		"value": {"full"}}, nil))
	if op := e.f.lastOp().GetSetSetting(); op.GetTargetId() != "dev_laptop" || op.GetValue() != `"full"` || op.GetRule() != "" {
		t.Fatalf("a device: %v", op)
	}
	e.apply(e.req("POST", "/settings", url.Values{"layer": {"network"}, "key": {"dns.mode"}, "clear": {"on"}}, nil))
	if op := e.f.lastOp().GetSetSetting(); op.GetLayer() != "network" || op.GetValue() != "" || op.GetRule() != "" {
		t.Fatalf("remove: %v", op)
	}
	for _, bad := range []url.Values{
		{"layer": {"network"}, "key": {"nope"}, "value": {"x"}},
		{"layer": {"group"}, "target": {""}, "key": {"dns.mode"}, "value": {"full"}},
		{"layer": {"group"}, "target": {"nope"}, "key": {"dns.mode"}, "value": {"full"}},
		{"layer": {"network"}, "key": {"dns.mode"}, "rule": {"maybe"}},
		{"layer": {"network"}, "key": {"dns.mode"}},
	} {
		if w := e.req("POST", "/settings", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad setting %v: %s", bad, w.Header().Get("Location"))
		}
	}
}

// conflicts are a change set in conflict of alice and one of bob.
func (f *fake) conflicts() []*apiv1.GetChangeSetResponse {
	var out []*apiv1.GetChangeSetResponse
	for _, c := range []struct{ id, author string }{{"chg_mine", "usr_alice"}, {"chg_bobs", "usr_bob"}} {
		body, _ := proto.Marshal(&raftv1.ChangeSet{Id: c.id, AuthorUserId: c.author,
			Operations: []*raftv1.Operation{admin.Op(&raftv1.CreateGroup{Id: "grp_x", Name: "x"})}})
		out = append(out, &apiv1.GetChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT,
			ChangeSet: &signv1.Signed{Body: body}, Effects: &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW}})
	}
	return out
}

func (f *fake) Revisions(_ context.Context, limit uint32) ([]*apiv1.Revision, error) {
	f.revLimit = limit
	undo := admin.Op(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"})
	return []*apiv1.Revision{
		{Number: 7, Hash: []byte{7}, PrevHash: []byte{6}, AuthorLogin: "alice", ChangeSetId: "chg_7", Reversible: true,
			Operations: []*raftv1.Operation{admin.Op(&raftv1.SetPolicy{Text: "allow from any to any tcp/22\n"})},
			Undo:       []*raftv1.Operation{undo}},
		{Number: 6, Hash: []byte{6}, PrevHash: []byte{5}, AuthorLogin: "bob", ChangeSetId: "chg_6",
			Operations: []*raftv1.Operation{admin.Op(&raftv1.SetDeviceState{DeviceId: "dev_phone", State: "revoked"})}},
	}, nil
}

func (f *fake) Rebase(_ context.Context, id string) (string, *apiv1.Effects, error) {
	f.record("rebase " + id)
	return "chg_again", &apiv1.Effects{}, nil
}

// TestChangesRevisions (release 0.16): the own change sets in conflict with Rebase; the revisions with the check of
// the hash chain, the undo operations and Roll back (the review of the undo operations).
func TestChangesRevisions(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/changes", nil, nil).Body.String()
	for _, want := range []string{"Your change sets in conflict", "chg_mine", "/changes/chg_mine/rebase", "Revisions",
		"the history is complete.", "/revisions/7/rollback", "Not reversible."} {
		if !strings.Contains(body, want) {
			t.Errorf("the changes page has no %q", want)
		}
	}
	if strings.Contains(body, "chg_bobs") {
		t.Error("the change set of bob in the list of the own conflicts")
	}
	w := e.req("POST", "/changes/chg_mine/rebase", url.Values{}, nil)
	if !e.f.called("rebase chg_mine") || !strings.Contains(w.Header().Get("Location"), "chg_again") {
		t.Errorf("rebase: %s", w.Header().Get("Location"))
	}
	e.apply(e.req("POST", "/revisions/7/rollback", url.Values{}, nil))
	if op := e.f.lastOp().GetSetPolicy(); op.GetText() != "allow from any to any icmp\n" {
		t.Fatalf("rollback: %v", e.f.lastOp())
	}
	// Plan 67 B13 (GUI-08): the page shows "Roll back …" for up to 1000 revisions, so the rollback reads as many.
	if e.f.revLimit < 1000 {
		t.Errorf("the rollback reads only the newest %d revisions", e.f.revLimit)
	}
	for _, n := range []string{"6", "3", "x"} {
		if w := e.req("POST", "/revisions/"+n+"/rollback", url.Values{}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
			t.Errorf("rollback of %s: a review", n)
		}
	}
}

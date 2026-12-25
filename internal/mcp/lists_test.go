package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// manyHosts are 2000 devices: every tenth revoked, every hundredth pending; the owners alice and bob; the group eng on
// the even ones.
func manyHosts() []*apiv1.Device {
	var out []*apiv1.Device
	for i := range 2000 {
		d := &apiv1.Device{Name: fmt.Sprintf("dev%04d", i), Id: fmt.Sprintf("dev_%d", i), Owner: "alice",
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: "10.87.0.1", Groups: []string{"all"}}
		if i%2 == 0 {
			d.Groups = append(d.Groups, "eng")
			d.Owner = "bob"
		}
		switch {
		case i%10 == 1:
			d.State = apiv1.DeviceState_DEVICE_STATE_REVOKED
		case i%100 == 3:
			d.State = apiv1.DeviceState_DEVICE_STATE_PENDING
		}
		out = append(out, d)
	}
	return out
}

// TestListDevicesFilters (MCP-01, plan 67 B6, question 584, the target R5): list_devices has the state filter (default
// current: no revoked device), the owner, the group, a name prefix and a limit (default 200) with the total and
// truncated; the default answer of 2000 devices stays below 200 KB.
func TestListDevicesFilters(t *testing.T) {
	cs := connect2(t, &fake{hosts: manyHosts()}, Options{})
	list := func(args map[string]any) DeviceList {
		t.Helper()
		out, isErr := call(t, cs, "list_devices", args)
		if isErr {
			t.Fatalf("list_devices %v: %s", args, out)
		}
		var l DeviceList // the text copy first, then the structured content
		if err := json.NewDecoder(strings.NewReader(out)).Decode(&l); err != nil {
			t.Fatalf("list_devices %v: %v", args, err)
		}
		return l
	}
	out, _ := call(t, cs, "list_devices", map[string]any{})
	if len(out) > 200<<10 {
		t.Errorf("the default answer has %d bytes", len(out))
	}
	l := list(map[string]any{})
	if len(l.Devices) != 200 || l.Total != 1800 || !l.Truncated {
		t.Errorf("default: %d devices, total %d, truncated %v", len(l.Devices), l.Total, l.Truncated)
	}
	for _, d := range l.Devices {
		if d.State == "revoked" {
			t.Fatalf("default: a revoked device %s", d.Name)
		}
	}
	if l := list(map[string]any{"state": "pending", "limit": 1000}); l.Total != 20 || len(l.Devices) != 20 || l.Truncated {
		t.Errorf("pending: %d devices, total %d, truncated %v", len(l.Devices), l.Total, l.Truncated)
	}
	if l := list(map[string]any{"state": "all", "owner": "bob", "group": "eng", "limit": 2000}); l.Total != 1000 {
		t.Errorf("bob in eng: total %d", l.Total)
	}
	if l := list(map[string]any{"name": "dev19"}); l.Total != 90 || l.Devices[0].Name != "dev1900" {
		t.Errorf("name prefix: total %d", l.Total)
	}
	for _, bad := range []map[string]any{{"state": "gone"}, {"limit": 5000}, {"limit": -1}} {
		if out, isErr := call(t, cs, "list_devices", bad); !isErr {
			t.Errorf("%v: no error: %s", bad, out[:min(len(out), 200)])
		} else if !strings.Contains(out, "state") && !strings.Contains(out, "limit") {
			t.Errorf("%v: %s", bad, out)
		}
	}
}

// decode reads the first JSON value of a tool answer (the text copy).
func decode[T any](t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) T {
	t.Helper()
	out, isErr := call(t, cs, name, args)
	if isErr {
		t.Fatalf("%s %v: %s", name, args, out)
	}
	var v T
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&v); err != nil {
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return v
}

// TestListUsersGroupsAudit (MCP-01, MCP-02, MCP-12, plan 67 B6): list_users and list_groups have a name prefix and a
// limit with the total; list_audit_events has a limit (default 100), the filters action, actor and target, and the
// hash chain only on request; list_proposals has a state and the origin.
func TestListUsersGroupsAudit(t *testing.T) {
	f := &fake{}
	for i := range 300 {
		f.users = append(f.users, &apiv1.User{Id: fmt.Sprintf("usr_%d", i), Login: fmt.Sprintf("u%03d", i), State: "active"})
		f.groups = append(f.groups, &apiv1.Group{Id: fmt.Sprintf("grp_%d", i), Name: fmt.Sprintf("g%03d", i)})
		f.audit = append(f.audit, &apiv1.AuditEvent{Id: fmt.Sprintf("aud_%d", i), Action: []string{"device.renew",
			"user.login"}[i%2], Actor: fmt.Sprintf("u%03d", i%3), Target: "laptop", TimeMs: int64(1000 + i),
			Hash: []byte{1}})
	}
	body, _ := proto.Marshal(&raftv1.ChangeSet{Id: "chg_1", AuthorUserId: "usr_alice", Origin: "mcp: claude"})
	f.changes = []*apiv1.GetChangeSetResponse{{ChangeSet: &signv1.Signed{Body: body},
		State: apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT}}
	cs := connect2(t, f, Options{})
	if u := decode[UserList](t, cs, "list_users", map[string]any{}); len(u.Users) != 200 || u.Total != 300 || !u.Truncated {
		t.Errorf("users: %d, total %d, truncated %v", len(u.Users), u.Total, u.Truncated)
	}
	if u := decode[UserList](t, cs, "list_users", map[string]any{"name": "u1"}); u.Total != 100 || u.Truncated {
		t.Errorf("users u1: total %d", u.Total)
	}
	if g := decode[GroupList](t, cs, "list_groups", map[string]any{"limit": 10}); len(g.Groups) != 10 || g.Total != 300 {
		t.Errorf("groups: %d, total %d", len(g.Groups), g.Total)
	}
	a := decode[AuditList](t, cs, "list_audit_events", map[string]any{})
	if len(a.Events) != 100 || a.Total != 300 || !a.Truncated || a.Events[0].ID != "aud_299" || a.Events[0].Hash != "" {
		t.Errorf("audit: %d, total %d, truncated %v, first %+v", len(a.Events), a.Total, a.Truncated, a.Events[0])
	}
	a = decode[AuditList](t, cs, "list_audit_events", map[string]any{"action": "user.login", "actor": "u000",
		"target": "laptop", "chain": true, "limit": 1000})
	if a.Total != 50 || a.Truncated || a.Events[0].Hash == "" {
		t.Errorf("audit filters: total %d, truncated %v, first %+v", a.Total, a.Truncated, a.Events[0])
	}
	p := decode[ProposalList](t, cs, "list_proposals", map[string]any{"state": "conflict"})
	if f.csState != apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT || len(p.Proposals) != 1 ||
		p.Proposals[0].Origin != "mcp: claude" || p.Proposals[0].State == "" {
		t.Errorf("proposals: state %v, %+v", f.csState, p)
	}
	if out, isErr := call(t, cs, "list_proposals", map[string]any{"state": "gone"}); !isErr {
		t.Errorf("state gone: %s", out)
	}
}

// TestGroupsOneLookup (MCP-08, plan 67 B6): a proposal with several groups looks the groups up one time.
func TestGroupsOneLookup(t *testing.T) {
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"propose_device_groups", map[string]any{"device": "db", "groups": []string{"a", "b", "c"}}},
		{"propose_node_groups", map[string]any{"node": "n1", "groups": []string{"a", "b", "c"}}},
		{"propose_profile_put", map[string]any{"name": "servers", "groups": []string{"a", "b", "c"}}},
	} {
		f := &fake{}
		cs := connect2(t, f, Options{})
		if out, isErr := call(t, cs, c.tool, c.args); isErr {
			t.Errorf("%s: %s", c.tool, out)
		}
		if f.groupLookups != 1 {
			t.Errorf("%s: %d group lookups", c.tool, f.groupLookups)
		}
	}
}

// TestTraceToolsNotReadOnly (MCP-14, plan 67 B6, question 584): reports_device and the debug queries leave a trace
// (an audit event, a read that the users see, a query on the device): no read-only hint, so that a client asks.
func TestTraceToolsNotReadOnly(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if traceTools[tool.Name] && tool.Annotations != nil && tool.Annotations.ReadOnlyHint {
			t.Errorf("%s has the read-only hint", tool.Name)
		}
	}
}

// TestToolListSize (the target R7, plan 67 §4): tools/list stays below a fixed size, so that a client can load it.
func TestToolListSize(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	t.Logf("tools/list: %d tools, %d bytes", len(res.Tools), len(b))
	if len(b) > 256<<10 {
		t.Errorf("tools/list has %d bytes (limit 256 KB)", len(b))
	}
}

// TestListDevicesProfileOwner: the owner filter profile:<name> selects the devices of the profile; the owner of such a
// device is profile:<ID of the profile> (the server), as in admin device list -owner.
func TestListDevicesProfileOwner(t *testing.T) {
	hosts := []*apiv1.Device{
		{Name: "db", Id: "dev_2", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "profile:prf_1"},
		{Name: "laptop", Id: "dev_1", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "alice"},
	}
	cs := connect2(t, &fake{hosts: hosts}, Options{})
	for _, owner := range []string{"profile:servers", "profile:prf_1"} {
		out, isErr := call(t, cs, "list_devices", map[string]any{"owner": owner})
		if isErr {
			t.Fatalf("list_devices owner %s: %s", owner, out)
		}
		var l DeviceList
		if err := json.NewDecoder(strings.NewReader(out)).Decode(&l); err != nil {
			t.Fatal(err)
		}
		if l.Total != 1 || l.Devices[0].Name != "db" {
			t.Errorf("owner %s: %+v", owner, l)
		}
	}
}

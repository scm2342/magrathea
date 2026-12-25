package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestReviewInformation (GUI review 0.54 group B: R2 B2, R2 B3, R4 M5, R4 M6, R1 M1, R1 M6): the reviews show the
// old and the new values with names, the note of each action is its own, and long values go into the body.
func TestReviewInformation(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	for _, c := range []struct {
		what, path string
		form       url.Values
		want, not  []string
	}{
		{"device groups", "/devices/dev_laptop/groups", url.Values{"groups": {"dev db"}},
			[]string{"Before: none. After: db, dev."}, nil},
		{"node groups", "/devices/nod_n1/groups", url.Values{"groups": {"dev"}},
			[]string{"Before: db. After: dev."}, []string{"mg:node"}},
		{"group users", "/groups/grp_dev/users", url.Values{"users": {"alice bob"}},
			[]string{"Before: alice. After: alice, bob."}, nil},
		{"IdP value", "/groups/grp_dev/idp", url.Values{"idp": {"corp"}, "value": {"admins"}},
			[]string{"<h1>The IdP value of the group dev: corp value admins</h1>", "Before: none. After: corp value admins."},
			[]string{"(high)"}},
		{"unlink", "/users/usr_bob/idp", url.Values{"idp": {""}, "key": {""}},
			[]string{"<h1>No IdP account for bob</h1>", "can no longer log in"}, []string{"can log in as the user"}},
		{"link", "/users/usr_bob/idp", url.Values{"idp": {"corp"}, "key": {"bob@corp"}},
			[]string{"can log in as the user"}, []string{"(critical)"}},
		{"remove a target", "/advanced/backup/target/bkt_1/remove", nil,
			[]string{"<h1>Remove the backup target offsite</h1>"}, []string{"bkt_1</h1>"}},
		{"cancel a target", "/advanced/backup/target/bkt_1/cancel", nil,
			[]string{"<h1>Cancel the waiting change of the backup target offsite</h1>"}, nil},
		{"recipients", "/advanced/backup/recipients", url.Values{"recipients": {"age1pq1aaa age1pq1bbb"}},
			[]string{"<h1>The recipients of the backups: 2 keys</h1>", `<h2 id="h-detail">The new recipients</h2>`,
				"age1pq1aaa\nage1pq1bbb"}, []string{"age1pq1aaa age1pq1bbb</h1>"}},
		{"debug on", "/debug/settings/allowed", url.Values{"on": {"on"}}, nil, []string{"Off ends"}},
		{"debug off", "/debug/settings/allowed", url.Values{"on": {"off"}}, []string{"Off ends all open debug sessions."}, nil},
	} {
		b := e.reviewOf(c.what, "POST", c.path, c.form)
		for _, w := range c.want {
			if !strings.Contains(b, w) {
				t.Errorf("%s: no %q: %s", c.what, w, b)
			}
		}
		for _, n := range c.not {
			if strings.Contains(b, n) {
				t.Errorf("%s: %q: %s", c.what, n, b)
			}
		}
	}
	// The error of a device name that is not a device.
	loc := e.req("POST", "/debug/settings/session", url.Values{"device": {"example"}, "on": {"on"}}, nil).Header().Get("Location")
	if u, _ := url.Parse(loc); u.Query().Get("error") != "Debug session: no device has the name \"example\"; nothing changed." {
		t.Errorf("no device: %s", loc)
	}
	loc = e.req("POST", "/reports/service", url.Values{"device": {"example"}, "on": {"on"}}, nil).Header().Get("Location")
	if u, _ := url.Parse(loc); !strings.Contains(u.Query().Get("error"), `no device has the name "example"`) {
		t.Errorf("reports, no device: %s", loc)
	}
}

// TestDebugNotice (GUI review 0.54 group B: R1 H2): the notice after a change of the debug mode of this device says
// the change, not the name of the action ("mcp-always", "service-on").
func TestDebugNotice(t *testing.T) {
	e := newEnv(t)
	e.login()
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"action": {"on"}, "for": {"1h"}, "scope-state": {"on"}}, "Debug mode: on for 1h, scopes state."},
		{url.Values{"action": {"off"}}, "Debug mode: off."},
		{url.Values{"action": {"mcp-always"}, "on": {"on"}}, "Debug mode: MCP sessions are always permitted on this device."},
		{url.Values{"action": {"mcp-always"}, "on": {"off"}}, "Debug mode: MCP sessions are no longer always permitted on this device."},
		{url.Values{"action": {"service-on"}, "service-for": {"3d"}},
			"Debug mode: the consent for the sessions of an admin is given (for 3d, scopes state)."},
		{url.Values{"action": {"service-off"}}, "Debug mode: the consent for the sessions of an admin ended."},
	} {
		loc := e.req("POST", "/device/debug", c.form, nil).Header().Get("Location")
		if u, _ := url.Parse(loc); u.Query().Get("notice") != c.want {
			t.Errorf("%v: %s, want %q", c.form, loc, c.want)
		}
	}
}

// TestOfflineRootCommands (GUI review 0.54 group B: R4 H2, R4 M12): the command of the offline root has each field
// of the form.
func TestOfflineRootCommands(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.offlineRoot = true, true
	for _, c := range []struct {
		path string
		form url.Values
		want string
	}{
		{"/advanced/nodes/nod_n2/endpoints", url.Values{"hosts": {"a.example.org, b.example.org"}, "nebula_port": {"4243"},
			"api_port": {"7444"}, "overlap": {"3d"}},
			"magrathea admin node endpoints -endpoint a.example.org,b.example.org -nebula-port 4243 -api-port 7444 " +
				"-overlap 3d n2 -root-key <file>"},
		{"/advanced/nodes/nod_n2/endpoints", url.Values{"hosts": {"a.example.org"}},
			"magrathea admin node endpoints -endpoint a.example.org -overlap 7d n2 -root-key <file>"},
		{"/advanced/nodes", url.Values{"request": {"MGN1:abc"}, "role": {"nonvoter"}},
			"magrathea admin node add -nonvoter <request file> -root-key <file>"},
		{"/advanced/nodes", url.Values{"request": {"MGN1:abc"}, "role": {"auto"}},
			"magrathea admin node add <request file> -root-key <file>"},
		{"/advanced/nodes/nod_n2/demote", nil, "magrathea admin node demote n2 -root-key <file>"},
	} {
		loc := e.req("POST", c.path, c.form, nil).Header().Get("Location")
		if u, _ := url.Parse(loc); u.Query().Get("cmd") != c.want {
			t.Errorf("%s %v: %q, want %q", c.path, c.form, u.Query().Get("cmd"), c.want)
		}
	}
}

// TestFeatureLabels (GUI review 0.54 group B: R4 H3): the features of the gate show as labels, the name small.
func TestFeatureLabels(t *testing.T) {
	for name, want := range map[string]string{"op/60": "Operation: ", "cmd/39/1": "Command: ", "check/fixes-0.30": "Check: fixes 0.30",
		"device/debug-grant": "Device feature: debug grant", "op/x": "op/x", "other": "other"} {
		if got := featureLabel(name); !strings.HasPrefix(got, want) || (want == "Operation: " || want == "Command: ") && got == want {
			t.Errorf("featureLabel(%q) = %q, want %q…", name, got, want)
		}
	}
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, w := range []string{"<li>" + featureLabel("cmd/39/1") + ` <span class="small dim">cmd/39/1</span></li>`,
		featureLabel("op/60") + " (op/60; lacking: n2 (0.15.0))",
		"<td>" + featureLabel("device/test") + ` <span class="small dim">device/test</span></td>`} {
		if !strings.Contains(b, w) {
			t.Errorf("Advanced: no %q", w)
		}
	}
}

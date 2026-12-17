package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"google.golang.org/protobuf/proto"
)

// TestOverrides (plans/24, ADR-0017): the rules simple, advanced and locked for the overrides of the user; the
// advanced mode; a locked rule removes an override; the exit selection of release 0.7 is an override.
func TestOverrides(t *testing.T) {
	windowsLater(t, "e", "the generation store and the control socket of Nebula")
	withExitNodes(t) // the route 0.0.0.0/0 of an exit node (not on macOS)
	dir := t.TempDir()
	a := newAgent(dir, time.Now)
	a.state = &State{Exit: "eu-1"} // release 0.7: the selection in agent.json
	b := &apiv1.ConfigBundle{NebulaConfig: []byte("lighthouse:\n  interval: 60\ntun:\n  unsafe_routes:\n    - route: 192.168.10.0/24\n" +
		"      via:\n        - gateway: 10.87.0.31\n          weight: 1\n"),
		Settings: []*apiv1.Setting{
			{Key: "tun.mtu", Value: "1400", Rule: "advanced", Source: "group:a"},
			{Key: "log.level", Value: `"warning"`, Rule: "locked", Source: "network"},
			{Key: "routes.unused", Value: "[]", Rule: "simple", Source: "network"},
		},
		Routes:    []*apiv1.GatewayRoute{{Name: "office", Cidrs: []string{"192.168.10.0/24"}}},
		ExitOffer: &apiv1.ExitOffer{Mode: "optional", ExitNodes: []*apiv1.ExitNodeAddress{{Name: "eu-1", Ip4: "10.87.0.20"}}},
	}
	raw, _ := proto.Marshal(b)
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	if sel := a.exitSelection(b); sel != "eu-1" {
		t.Errorf("the selection of 0.7: %q", sel)
	}
	if err := a.SetOverride("tun.mtu", "1500", false); err == nil || !strings.Contains(err.Error(), "advanced mode") {
		t.Errorf("advanced without the advanced mode: %v", err)
	}
	if err := a.SetOverride("log.level", `"debug"`, false); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("locked: %v", err)
	}
	if err := a.SetOverride("exit.mode", `"off"`, false); err == nil {
		t.Error("exit.mode by the user")
	}
	if err := a.SetAdvanced(true, false); err == nil {
		t.Error("advanced mode without the confirmation")
	}
	if err := a.SetAdvanced(true, true); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOverride("tun.mtu", "1500", false); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOverride("routes.unused", `["office"]`, false); err != nil {
		t.Fatal(err)
	}
	yml, err := a.gens.Read("nebula.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mtu: 1500", "level: warning", "route: 0.0.0.0/0"} {
		if !strings.Contains(string(yml), want) {
			t.Errorf("no %q in\n%s", want, yml)
		}
	}
	if strings.Contains(string(yml), "192.168.10.0/24") {
		t.Errorf("the unused route is in\n%s", yml)
	}
	if !a.customSettings(b) {
		t.Error("custom settings")
	}
	// The admin locks tun.mtu: the override goes.
	b.Settings[0].Rule = "locked"
	if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
		t.Fatal(err)
	}
	if o := a.loadOverrides(); o.Values["tun.mtu"] != "" || o.Values["routes.unused"] == "" {
		t.Errorf("after the lock: %v", o.Values)
	}
	if st, _ := os.ReadFile(a.path("agent.json")); strings.Contains(string(st), `"exit"`) {
		t.Errorf("the selection is still in agent.json: %s", st)
	}
	// Reset all: the default selection of the mode optional is none.
	if err := a.SetOverride("", "", true); err != nil {
		t.Fatal(err)
	}
	if sel := a.exitSelection(b); sel != "" {
		t.Errorf("after the reset: %q", sel)
	}
}

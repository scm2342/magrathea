//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/testplatform"
)

// gkAdminNode is a fake server node with the list of the gatekeepers.
type gkAdminNode struct {
	apiv1connect.UnimplementedAdminServiceHandler
	list *apiv1.ListGatekeepersResponse
}

func (n *gkAdminNode) ListGatekeepers(context.Context, *connect.Request[apiv1.ListGatekeepersRequest]) (*connect.Response[apiv1.ListGatekeepersResponse], error) {
	return connect.NewResponse(n.list), nil
}

// nodeDevice is an admin.Device that sends each call to the fake node (no agent of the host).
type nodeDevice struct {
	admin.Device
	url string
}

func (d nodeDevice) Identity(context.Context) (string, string, string, error) {
	return "dev_1", "net_1", "", nil
}
func (d nodeDevice) Call(_ context.Context, _ string, fn func(h *http.Client, base string) error) error {
	return fn(http.DefaultClient, d.url)
}

// runGatekeeperRead runs a read of admin gatekeeper with the fake node.
func runGatekeeperRead(t *testing.T, list *apiv1.ListGatekeepersResponse, verb string, args ...string) (string, error) {
	t.Helper()
	_, h := apiv1connect.NewAdminServiceHandler(&gkAdminNode{list: list})
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	c, err := admin.New(ctx, nodeDevice{url: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	run := gatekeeperAdmin("gatekeeper", verb)(fs, &clientCtx{c: c, ctx: ctx}, cmdIO{stdout: &out})
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	err = run()
	return out.String(), err
}

// TestAdminGatekeeperReads (plan 79 step f1): list, show and held print the state, the scope, the brake, the held
// causes (the text of the gatekeeper as not verified and clean) and the exemptions; "expired" is a revoked gatekeeper
// at or after its expiry; before the gate the list says so.
func TestAdminGatekeeperReads(t *testing.T) {
	exp := time.Now().Add(48 * time.Hour).UnixMilli()
	l := &apiv1.ListGatekeepersResponse{Enabled: true, Gatekeepers: []*apiv1.GatekeeperInfo{
		{Id: "gtk_1", Name: "wonko", ScopeName: "managed", Causes: 2, ScopeDevices: 12, BrakedMs: 1, BrakeHour: 3,
			BrakeHourLimit: 3, BrakeWindow: 4, BrakeWindowLimit: 6, NetworkWindowLimit: 1000, KeyId: "kid",
			Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", Mode: "required", FreshMs: 3600_000,
				GraceMs: 86400_000, BrakeCount: 3, BrakePercent: 2, WindowCount: 30, WindowPercent: 5, Help: "Ask IT",
				ExpiresMs: exp, Presence: true, Destinations: []*raftv1.GatekeeperDestination{
					{TargetKind: "device", TargetId: "dev_1", Proto: "tcp", Ports: []uint32{443, 8443}},
					{TargetKind: "k8s-service", TargetId: "k8p_1", Proto: "udp", Ports: []uint32{1194}}}},
			DestinationNames: []string{"mdm", "prod/it/vpn"},
			Held: []*apiv1.HeldVerdict{{DeviceName: "laptop", HeldMs: 1, Reason: "disk", Text: "Encrypt\x1b[2J"},
				{DeviceName: "phone", HeldMs: 2, Missing: true}}},
		{Id: "gtk_2", Name: "old", RevokedMs: 10, Settings: &raftv1.GatekeeperSettings{ScopeKind: "profile",
			Mode: "verdict", ExpiresMs: 10}},
	}, Exemptions: []*apiv1.DeviceExemption{{DeviceName: "laptop", UntilMs: exp, By: "alice", Reason: "travel",
		Recent: 2, Active: true}}}
	out, err := runGatekeeperRead(t, l, "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"wonko", "active, braked", "group managed", "2 of 12", "old", "expired",
		"Exemptions:", "laptop: until", "by alice: travel (2 exemptions in 30 days)"} {
		if !strings.Contains(out, want) {
			t.Errorf("list has no %q:\n%s", want, out)
		}
	}
	out, err = runGatekeeperRead(t, l, "show", "wonko")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Gatekeeper:  wonko (gtk_1)", "Mode:        required (an ok is current for 1h, then a grace period of 24h)",
		"max(3, 2% of the scope)", "new causes 3 of 3 in one hour, 4 of 6 in 72 hours", "Help text:   Ask IT",
		"Presence:    yes", "Destinations for the repair:\n  mdm:tcp/443,8443\n  prod/it/vpn:udp/1194\n",
		"decide -apply|-drop wonko", "laptop, held", "disk (message, not verified: Encrypt\\x1b[2J)",
		"phone, held", "no current report"} {
		if !strings.Contains(out, want) {
			t.Errorf("show has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("show has a control character:\n%q", out)
	}
	if _, err := runGatekeeperRead(t, l, "show", "nothing"); err == nil || !strings.Contains(err.Error(), "no gatekeeper") {
		t.Errorf("show of an unknown gatekeeper: %v", err)
	}
	if out, err = runGatekeeperRead(t, l, "held"); err != nil || !strings.Contains(out, "wonko (active, braked;") ||
		strings.Contains(out, "old") {
		t.Errorf("held: %v\n%s", err, out)
	}
	if out, err = runGatekeeperRead(t, l, "held", "old"); err != nil || !strings.Contains(out, "No held causes.") {
		t.Errorf("held old: %v\n%s", err, out)
	}
	if out, err = runGatekeeperRead(t, &apiv1.ListGatekeepersResponse{}, "list"); err != nil ||
		!strings.Contains(out, "feature gatekeeper/verdicts") {
		t.Errorf("before the gate: %v\n%s", err, out)
	}
}

// TestAdminGatekeeperFlags (plan 79 step f1): create gives each value with the defaults of the CLI (the percents 2
// and 5); set gives only the flags of the command line, also a value of 0.
func TestAdminGatekeeperFlags(t *testing.T) {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	f := newGatekeeperFlags(fs, true)
	if err := fs.Parse([]string{"-name", "wonko", "-group", "managed"}); err != nil {
		t.Fatal(err)
	}
	s := f.spec(fs, true)
	if s.Name != "wonko" || s.Group != "managed" || s.Mode != "verdict" || *s.BrakeCount != 10 || *s.BrakePercent != 2 ||
		*s.WindowCount != 30 || *s.WindowPercent != 5 || *s.Fresh != 24*time.Hour || *s.Grace != 7*24*time.Hour ||
		*s.JoinGrace != 0 || *s.Expires != 90*24*time.Hour || *s.Help != "" || *s.Presence || s.Destinations != nil {
		t.Errorf("create: %+v", s)
	}
	fs = flag.NewFlagSet("set", flag.ContinueOnError)
	f = newGatekeeperFlags(fs, false)
	if fs.Lookup("name") != nil || fs.Lookup("out") != nil {
		t.Error("set has -name or -out")
	}
	if err := fs.Parse([]string{"-brake-percent", "0", "-join-grace", "2d"}); err != nil {
		t.Fatal(err)
	}
	s = f.spec(fs, false)
	if s.Mode != "" || s.BrakeCount != nil || s.WindowPercent != nil || s.Help != nil || s.Expires != nil ||
		s.BrakePercent == nil || *s.BrakePercent != 0 || s.JoinGrace == nil || *s.JoinGrace != 48*time.Hour ||
		s.Presence != nil || s.Destinations != nil {
		t.Errorf("set: %+v", s)
	}
	// Plan 79 step g: -presence and -destination (repeated; none removes all).
	fs = flag.NewFlagSet("set", flag.ContinueOnError)
	f = newGatekeeperFlags(fs, false)
	if err := fs.Parse([]string{"-presence=false", "-destination", "mdm:tcp/443", "-destination",
		"prod/it/vpn:udp/1194"}); err != nil {
		t.Fatal(err)
	}
	s = f.spec(fs, false)
	if s.Presence == nil || *s.Presence || strings.Join(s.Destinations, " ") != "mdm:tcp/443 prod/it/vpn:udp/1194" {
		t.Errorf("set with the presence and destinations: %+v", s)
	}
}

// TestGatekeeperTokenOut (plan 79 §4.1): the token goes into a file of mode 0600, or to the standard output as a
// secret (with -json only into the JSON object).
func TestGatekeeperTokenOut(t *testing.T) {
	var b bytes.Buffer
	if err := gatekeeperTokenOut(&b, nil, "gatekeeper wonko (gtk_1)", "MGK1:secret"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "shown only now") || !strings.Contains(b.String(), "MGK1:secret") ||
		!strings.Contains(b.String(), admin.EnvGatekeeperTokenFile) {
		t.Errorf("stdout:\n%s", b.String())
	}
	file := filepath.Join(t.TempDir(), "wonko.token")
	b.Reset()
	f, err := openTokenFile(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	if err := f.write("MGK1:secret"); err != nil {
		t.Fatal(err)
	}
	if err := gatekeeperTokenOut(&b, f, "gatekeeper wonko (gtk_1)", "MGK1:secret"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(file)
	if err != nil || strings.Contains(b.String(), "MGK1:secret") ||
		testplatform.UnixModes() && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v\n%s", fi, err, b.String())
	}
}

// TestGatekeeperUsage (S-682): the usage of admin gatekeeper create and set names each of their flags, and the usage of
// magrathea names each subcommand of the client.
func TestGatekeeperUsage(t *testing.T) {
	for _, verb := range []string{"create", "set"} {
		_, text, ok := strings.Cut(adminUsageText(t), "\n  gatekeeper "+verb+" ")
		if !ok {
			t.Fatalf("no usage of gatekeeper %s", verb)
		}
		text, _, _ = strings.Cut(text, "\n  gatekeeper ")
		fs := flag.NewFlagSet(verb, flag.ContinueOnError)
		gatekeeperAdmin("gatekeeper", verb)(fs, &clientCtx{}, cmdIO{})
		fs.VisitAll(func(f *flag.Flag) {
			if f.Name != "yes" && !strings.Contains(text, "-"+f.Name+" ") && !strings.Contains(text, "-"+f.Name+"]") && !strings.Contains(text, "-"+f.Name+"[") {
				t.Errorf("the usage of gatekeeper %s does not have -%s", verb, f.Name)
			}
		})
	}
	var out bytes.Buffer
	run([]string{"help"}, &out, &out)
	_, text, _ := strings.Cut(out.String(), "\n  gatekeeper ")
	text, _, _ = strings.Cut(text, "\n  monitor ")
	for _, c := range gatekeeperCommand().subs {
		if !strings.Contains(text, c.name) {
			t.Errorf("the usage of magrathea does not have gatekeeper %s: %q", c.name, text)
		}
	}
}

// adminUsageText is the output of magrathea admin without a subcommand.
func adminUsageText(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	run([]string{"help", "admin"}, &out, &out)
	return out.String()
}

// TestTUIGatekeeperCommands (plan 79 step f2): the palette of the TUI has the commands of the gatekeepers with their
// flags; list, show and held are reads, the others make a change set.
func TestTUIGatekeeperCommands(t *testing.T) {
	cat := tuiCatalog("/home/x/.local/share/magrathea", "/run/s.sock")
	by := map[string]int{}
	for i, c := range cat {
		by[c.Path] = i
	}
	flags := func(path string) map[string]bool {
		out := map[string]bool{}
		for _, f := range cat[by[path]].Flags {
			out[f.Name] = f.Bool
		}
		return out
	}
	for path, read := range map[string]bool{"admin gatekeeper list": true, "admin gatekeeper show": true,
		"admin gatekeeper held": true, "admin gatekeeper create": false, "admin gatekeeper set": false,
		"admin gatekeeper rotate": false, "admin gatekeeper pause": false, "admin gatekeeper resume": false,
		"admin gatekeeper revoke": false, "admin gatekeeper decide": false, "admin device exempt": false,
		"admin device unexempt": false} {
		i, ok := by[path]
		if !ok {
			t.Errorf("the palette has no %s", path)
			continue
		}
		if cat[i].Read != read {
			t.Errorf("%s: read %v", path, cat[i].Read)
		}
	}
	for _, want := range []string{"name", "group", "profile", "mode", "brake-percent", "help-text", "expires", "out",
		"presence", "destination"} {
		if _, ok := flags("admin gatekeeper create")[want]; !ok {
			t.Errorf("create has no flag -%s", want)
		}
	}
	if f := flags("admin gatekeeper decide"); !f["apply"] || !f["drop"] {
		t.Errorf("decide: -apply and -drop are not switches: %v", f)
	}
	if f := flags("admin device exempt"); len(f) < 2 || f["for"] || f["reason"] {
		t.Errorf("exempt: %v", f)
	}
}

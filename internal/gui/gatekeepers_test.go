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
	"github.com/scm2342/magrathea/internal/admin"
)

// The gatekeepers of the fake (plan 79 §4.10): mdm on the group dev with a held cause and the brake, the revoked
// gatekeeper old, and an exemption of the laptop.
func (f *fake) Gatekeepers(context.Context) (*apiv1.ListGatekeepersResponse, error) {
	now := f.now().UnixMilli()
	return &apiv1.ListGatekeepersResponse{Enabled: true, StateTimeMs: now, Gatekeepers: []*apiv1.GatekeeperInfo{{
		Id: "gtk_mdm", Name: "mdm", ScopeName: "dev", CreatedBy: "alice", CreatedMs: now - 86400_000, BrakedMs: now - 60_000,
		KeyId: "k1", ScopeDevices: 40, Causes: 2, BrakeHour: 11, BrakeHourLimit: 10, BrakeWindow: 11, BrakeWindowLimit: 30,
		NetworkWindow: 11, NetworkWindowLimit: 1000,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: "grp_dev", Mode: "verdict", FreshMs: 86400_000,
			GraceMs: 7 * 86400_000, BrakeCount: 10, BrakePercent: 2, WindowCount: 30, WindowPercent: 5,
			Help: "Ask the IT desk.", ExpiresMs: now + 90*86400_000, Presence: true,
			Destinations: []*raftv1.GatekeeperDestination{
				{TargetKind: "device", TargetId: "dev_repo", Proto: "tcp", Ports: []uint32{443, 8443}},
				{TargetKind: "device", TargetId: "dev_gone", Proto: "udp", Ports: []uint32{53}}}},
		DestinationNames: []string{"repo", ""},
		Held: []*apiv1.HeldVerdict{{DeviceId: "dev_phone", DeviceName: "phone", HeldMs: now - 60_000,
			Reason: "disk not encrypted", Text: "Encrypt the disk."}},
	}, {
		Id: "gtk_old", Name: "old", ScopeName: "servers", RevokedMs: now - 3600_000,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "profile", ScopeId: "prf_servers", Mode: "required",
			ExpiresMs: now + 86400_000},
	}}, Exemptions: []*apiv1.DeviceExemption{{DeviceId: "dev_laptop", DeviceName: "laptop",
		UntilMs: now + 3600_000, By: "alice", Reason: "travel", Recent: 1, Active: true}}}, nil
}

func (f *fake) Gatekeeper(ctx context.Context, ref string) (*apiv1.GatekeeperInfo, error) {
	l, _ := f.Gatekeepers(ctx)
	return admin.FindGatekeeper(l, ref)
}

func (f *fake) CreateGatekeeperOp(_ context.Context, s admin.GatekeeperSpec) (*raftv1.CreateGatekeeper, []byte, error) {
	if s.Group != "dev" && s.Profile != "servers" {
		return nil, nil, fmt.Errorf("no group %s", s.Group)
	}
	st := &raftv1.GatekeeperSettings{ScopeKind: "group", Mode: s.Mode, BrakePercent: admin.DefaultBrakePercent,
		ExpiresMs: f.now().Add(admin.DefaultGatekeeperLife).UnixMilli()}
	if s.BrakePercent != nil {
		st.BrakePercent = *s.BrakePercent
	}
	return &raftv1.CreateGatekeeper{Id: "gtk_" + s.Name, Name: s.Name, Settings: st}, []byte("seed"), nil
}

func (f *fake) GatekeeperToken(_ context.Context, id string, seed []byte) (string, error) {
	return "mgk_" + id + "_" + string(seed), nil
}

func (f *fake) SetGatekeeperOp(ctx context.Context, ref string, s admin.GatekeeperSpec) (*raftv1.SetGatekeeper, error) {
	g, err := f.Gatekeeper(ctx, ref)
	if err != nil {
		return nil, err
	}
	st := &raftv1.GatekeeperSettings{Mode: s.Mode, Help: g.GetSettings().GetHelp(), JoinGraceMs: -1} // -1: not given
	if s.JoinGrace != nil {
		st.JoinGraceMs = s.JoinGrace.Milliseconds()
	}
	if s.Help != nil {
		st.Help = *s.Help
	}
	if s.Expires != nil {
		st.ExpiresMs = f.now().Add(*s.Expires).UnixMilli()
	}
	if s.Presence != nil {
		st.Presence = *s.Presence
		st.BrakeCount = 1 // the mark of a given presence
	}
	for _, d := range s.Destinations { // the text as the ID: the test reads the spec
		st.Destinations = append(st.Destinations, &raftv1.GatekeeperDestination{TargetId: d})
	}
	return &raftv1.SetGatekeeper{GatekeeperId: g.GetId(), Settings: st}, nil
}

func (f *fake) RotateGatekeeperKeyOp(ctx context.Context, ref string) (*raftv1.RotateGatekeeperKey, []byte, error) {
	g, err := f.Gatekeeper(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	return &raftv1.RotateGatekeeperKey{GatekeeperId: g.GetId()}, []byte("seed2"), nil
}

func (f *fake) GatekeeperOp(ctx context.Context, ref, action string) (*raftv1.Operation, error) {
	g, err := f.Gatekeeper(ctx, ref)
	if err != nil {
		return nil, err
	}
	switch action {
	case "pause":
		return admin.Op(&raftv1.PauseGatekeeper{GatekeeperId: g.GetId()}), nil
	case "resume":
		return admin.Op(&raftv1.ResumeGatekeeper{GatekeeperId: g.GetId()}), nil
	case "revoke":
		return admin.Op(&raftv1.RevokeGatekeeper{GatekeeperId: g.GetId()}), nil
	case "apply", "drop":
		return admin.Op(&raftv1.DecideGatekeeperHold{GatekeeperId: g.GetId(), Apply: action == "apply"}), nil
	}
	return nil, fmt.Errorf("no action %s", action)
}

func (f *fake) ExemptDeviceOp(_ context.Context, device string, d time.Duration, reason string) (*raftv1.ExemptDevice, error) {
	if reason == "" {
		return nil, fmt.Errorf("an exemption needs a reason")
	}
	return &raftv1.ExemptDevice{DeviceId: "dev_" + device, UntilMs: f.now().Add(d).UnixMilli(), Reason: reason}, nil
}

func (f *fake) UnexemptDeviceOp(_ context.Context, device string) (*raftv1.ExemptDevice, error) {
	return &raftv1.ExemptDevice{DeviceId: "dev_" + device, End: true}, nil
}

// TestGatekeepersPage (plan 79 step f2): the gatekeepers with their state, the held causes and the exemptions; each
// form makes the operation of the CLI; the create and the key rotation give the token one time.
func TestGatekeepersPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := strings.ReplaceAll(e.req("GET", "/gatekeepers", nil, nil).Body.String(), "<wbr>", "")
	for _, want := range []string{"Add a gatekeeper", "Exempt a device", "mdm", "braked", "held by mdm",
		"disk not encrypted", "laptop", "travel", `<datalist id="targets">`, `href="/gatekeepers"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Gatekeepers has no %q", want)
		}
	}
	open := e.req("GET", "/gatekeepers?open=gtk_mdm", nil, nil).Body.String()
	for _, want := range []string{"/gatekeepers/gtk_mdm/apply", "/gatekeepers/gtk_mdm/drop", "/gatekeepers/gtk_mdm/set",
		"/gatekeepers/gtk_mdm/pause", "/gatekeepers/gtk_mdm/rotate", "/gatekeepers/gtk_mdm/revoke", "Ask the IT desk.",
		`name="fresh" value="24h"`, `name="grace" value="7d"`, `name="destinations" value="repo:tcp/443,8443"`,
		`name="presence" value="on" checked`} {
		if !strings.Contains(open, want) {
			t.Errorf("the open gatekeeper has no %q", want)
		}
	}
	if old := e.req("GET", "/gatekeepers?open=gtk_old", nil, nil).Body.String(); strings.Contains(old, "/gatekeepers/gtk_old/") {
		t.Error("the revoked gatekeeper has actions")
	}

	// Create: the result has the token as a download.
	w := e.req("POST", "/gatekeepers", url.Values{"name": {"intune"}, "scopekind": {"group"}, "scope": {"dev"},
		"mode": {"verdict"}, "brakepercent": {"0"}}, nil)
	loc := w.Header().Get("Location")
	e.apply(w)
	op := e.f.lastOp().GetCreateGatekeeper()
	if op.GetName() != "intune" || op.GetSettings().GetBrakePercent() != 0 {
		t.Fatalf("create: %v", e.f.lastOp())
	}
	done := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(done, "Download gatekeeper-intune.token") || !strings.Contains(done, admin.EnvGatekeeperTokenFile) {
		t.Fatalf("the result of create: %s", done)
	}
	if f := e.req("GET", loc+"/file/gatekeeper-intune.token", nil, nil).Body.String(); f != "mgk_gtk_intune_seed\n" {
		t.Errorf("the token: %q", f)
	}
	for _, bad := range []url.Values{{"name": {"x"}}, {"scope": {"dev"}}, {"name": {"x"}, "scope": {"dev"}, "fresh": {"soon"}},
		{"name": {"x"}, "scope": {"dev"}, "brakecount": {"many"}}, {"name": {"x"}, "scope": {"nogroup"}}} {
		if w := e.req("POST", "/gatekeepers", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad gatekeeper %v: %s", bad, w.Header().Get("Location"))
		}
	}

	// Set: an empty expiry keeps it; the help text changes.
	e.apply(e.req("POST", "/gatekeepers/gtk_mdm/set", url.Values{"mode": {"required"}, "help": {"Call 123."},
		"expires": {""}}, nil))
	if set := e.f.lastOp().GetSetGatekeeper(); set.GetGatekeeperId() != "gtk_mdm" || set.GetSettings().GetMode() != "required" ||
		set.GetSettings().GetHelp() != "Call 123." || set.GetSettings().GetExpiresMs() != 0 ||
		set.GetSettings().GetBrakeCount() != 0 || len(set.GetSettings().GetDestinations()) != 0 {
		t.Fatalf("set: %v", e.f.lastOp())
	}
	// S-682: an empty grace period after a join is none for a new gatekeeper; for a change, empty keeps it and 0 is none.
	if !strings.Contains(body, "Grace period after a join (empty: none; at most 7d)") {
		t.Error("the form of a new gatekeeper does not say that an empty grace period after a join is none")
	}
	if !strings.Contains(open, "Grace period after a join (empty: keep; 0: none; at most 7d)") {
		t.Error("the form of a change does not say how to set no grace period after a join")
	}
	for v, want := range map[string]int64{"": -1, "0": 0, "2d": 2 * 86400_000} {
		e.apply(e.req("POST", "/gatekeepers/gtk_mdm/set", url.Values{"joingrace": {v}}, nil))
		if got := e.f.lastOp().GetSetGatekeeper().GetSettings().GetJoinGraceMs(); got != want {
			t.Errorf("the grace period after a join %q: %d, want %d", v, got, want)
		}
	}
	// Plan 79 step g: the check box of the presence (a hidden off before it) and the destinations (empty: none).
	e.apply(e.req("POST", "/gatekeepers/gtk_mdm/set", url.Values{"presence": {"off"}, "destinations": {" "}}, nil))
	if st := e.f.lastOp().GetSetGatekeeper().GetSettings(); st.GetBrakeCount() != 1 || st.GetPresence() ||
		len(st.GetDestinations()) != 1 || st.GetDestinations()[0].GetTargetId() != "none" {
		t.Fatalf("set without the presence and the destinations: %v", st)
	}
	e.apply(e.req("POST", "/gatekeepers/gtk_mdm/set", url.Values{"presence": {"off", "on"},
		"destinations": {"repo:tcp/443  prod/it/vpn:udp/1194"}}, nil))
	if st := e.f.lastOp().GetSetGatekeeper().GetSettings(); !st.GetPresence() || len(st.GetDestinations()) != 2 ||
		st.GetDestinations()[1].GetTargetId() != "prod/it/vpn:udp/1194" {
		t.Fatalf("set with the presence and the destinations: %v", st)
	}

	// Rotate: a new token.
	w = e.req("POST", "/gatekeepers/gtk_mdm/rotate", url.Values{}, nil)
	loc = w.Header().Get("Location")
	e.apply(w)
	if e.f.lastOp().GetRotateGatekeeperKey().GetGatekeeperId() != "gtk_mdm" {
		t.Fatalf("rotate: %v", e.f.lastOp())
	}
	if f := e.req("GET", loc+"/file/gatekeeper-mdm.token", nil, nil).Body.String(); f != "mgk_gtk_mdm_seed2\n" {
		t.Errorf("the new token: %q", f)
	}

	for action, check := range map[string]func(*raftv1.Operation) bool{
		"pause":  func(o *raftv1.Operation) bool { return o.GetPauseGatekeeper() != nil },
		"resume": func(o *raftv1.Operation) bool { return o.GetResumeGatekeeper() != nil },
		"revoke": func(o *raftv1.Operation) bool { return o.GetRevokeGatekeeper() != nil },
		"apply":  func(o *raftv1.Operation) bool { return o.GetDecideGatekeeperHold().GetApply() },
		"drop": func(o *raftv1.Operation) bool {
			return o.GetDecideGatekeeperHold() != nil && !o.GetDecideGatekeeperHold().GetApply()
		},
	} {
		e.apply(e.req("POST", "/gatekeepers/mdm/"+action, url.Values{}, nil))
		if !check(e.f.lastOp()) {
			t.Errorf("%s: %v", action, e.f.lastOp())
		}
	}
	if w := e.req("POST", "/gatekeepers/mdm/delete", url.Values{}, nil); w.Code != 404 &&
		!strings.Contains(w.Header().Get("Location"), "nothing+changed") {
		t.Errorf("an unknown action: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.req("POST", "/gatekeepers/nope/pause", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"),
		"nothing+changed") {
		t.Errorf("an unknown gatekeeper: %s", w.Header().Get("Location"))
	}

	// The exemption and its end.
	e.apply(e.req("POST", "/gatekeepers/exempt", url.Values{"device": {"phone"}, "for": {"2d"}, "reason": {"repair"}}, nil))
	if ex := e.f.lastOp().GetExemptDevice(); ex.GetDeviceId() != "dev_phone" || ex.GetReason() != "repair" ||
		time.UnixMilli(ex.GetUntilMs()).Sub(e.f.now()) != 48*time.Hour {
		t.Fatalf("exempt: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/gatekeepers/exempt", url.Values{"device": {"phone"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "nothing+changed") {
		t.Errorf("an exemption without a reason: %s", w.Header().Get("Location"))
	}
	if !strings.Contains(e.req("GET", "/gatekeepers?open=laptop", nil, nil).Body.String(), "End the exemption") {
		t.Error("the active exemption has no end")
	}
	e.apply(e.req("POST", "/gatekeepers/unexempt", url.Values{"device": {"laptop"}}, nil))
	if ex := e.f.lastOp().GetExemptDevice(); ex.GetDeviceId() != "dev_laptop" || !ex.GetEnd() {
		t.Fatalf("unexempt: %v", e.f.lastOp())
	}
}

//go:build !magrathea_agent

package main

import (
	"flag"
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/tui"
)

// TestServiceOfferKeepsFields (S-454): admin service offer changes only the given flags of an existing offer; a new
// offer gets the defaults of question 518 (5 services for a profile, 3 with 8 hours for a group).
func TestServiceOfferKeepsFields(t *testing.T) {
	l := admin.ServiceLookup{Profiles: []*apiv1.Profile{{Id: "prf_web", Name: "web"}, {Id: "prf_new", Name: "new"}},
		Groups: []*apiv1.Group{{Id: "grp_a", Name: "a"}, {Id: "grp_b", Name: "b"}, {Id: "grp_staff", Name: "staff"},
			{Id: "grp_new", Name: "newgroup"}},
		Offers: []*apiv1.ServiceOfferInfo{{TargetKind: "profile", TargetId: "prf_web", TargetName: "web",
			Groups: []string{"a"}, Max: 7, LifetimeMs: 30 * 86_400_000, Approval: "none", ZoneNames: []string{"wiki"}},
			{TargetKind: "group", TargetId: "grp_staff", TargetName: "staff", Groups: []string{"a"}, Own: true, Max: 2,
				LifetimeMs: 3_600_000, Approval: "admin"}}}
	op := func(args ...string) *raftv1.PutServiceOffer {
		t.Helper()
		fs := flag.NewFlagSet("offer", flag.ContinueOnError)
		build := serviceOfferFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		o, err := build(l)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return o
	}
	// Only the groups of the offer of the profile web: the other fields stay.
	o := op("-profile", "web", "-to", "b")
	if !slices.Equal(o.GetGroups(), []string{"grp_b"}) || o.GetMax() != 7 || o.GetLifetimeMs() != 30*86_400_000 ||
		o.GetApproval() != "none" || !slices.Equal(o.GetZoneNames(), []string{"wiki"}) {
		t.Errorf("a change of the groups: %v", o)
	}
	// Only the maximum of the offer of the group staff.
	o = op("-group", "staff", "-max", "4")
	if !slices.Equal(o.GetGroups(), []string{"grp_a"}) || o.GetMax() != 4 || o.GetLifetimeMs() != 3_600_000 ||
		!o.GetOwn() || o.GetApproval() != "admin" {
		t.Errorf("a change of the maximum: %v", o)
	}
	// A flag with the value of the default is a change too.
	if o = op("-profile", "web", "-lifetime", "0", "-approval", "admin", "-zone", ""); o.GetLifetimeMs() != 0 ||
		o.GetApproval() != "admin" || len(o.GetZoneNames()) != 0 || o.GetMax() != 7 {
		t.Errorf("the given defaults: %v", o)
	}
	// New offers: the defaults.
	if o = op("-profile", "new", "-to", "a"); o.GetMax() != 5 || o.GetLifetimeMs() != 0 || o.GetApproval() != "admin" {
		t.Errorf("a new offer of a profile: %v", o)
	}
	if o = op("-group", "newgroup", "-own"); o.GetMax() != 3 || o.GetLifetimeMs() != 8*3_600_000 ||
		o.GetApproval() != "admin" || !o.GetOwn() {
		t.Errorf("a new offer of a group: %v", o)
	}
	if o = op("-profile", "web", "-clear"); !o.GetClear() || o.GetMax() != 0 {
		t.Errorf("the removal: %v", o)
	}
	// Plan 77 step f: -identity-strict; a change without it keeps it, -identity=false turns it off.
	if o = op("-profile", "web", "-identity", "-identity-strict"); !o.GetIdentity() || !o.GetIdentityStrict() {
		t.Errorf("-identity-strict: %v", o)
	}
	if o = op("-group", "staff", "-identity-strict"); !o.GetIdentityStrict() || o.GetIdentity() {
		t.Errorf("-identity-strict with own: %v", o)
	}
	l.Offers[0].Identity, l.Offers[0].IdentityStrict = true, true
	if o = op("-profile", "web", "-max", "3"); !o.GetIdentityStrict() {
		t.Errorf("a change keeps identity: strict: %v", o)
	}
	if o = op("-profile", "web", "-identity-strict=false"); o.GetIdentityStrict() || !o.GetIdentity() {
		t.Errorf("-identity-strict=false: %v", o)
	}
	if o = op("-profile", "web", "-identity=false"); o.GetIdentityStrict() || o.GetIdentity() {
		t.Errorf("-identity=false: %v", o)
	}
}

// TestTUIIdentityStrictFlags (plan 77 step f): the palette of the TUI has the flag -identity-strict of admin service
// put and offer (a bool) and of admin workload class put (on or off).
func TestTUIIdentityStrictFlags(t *testing.T) {
	want := map[string]bool{"admin service put": true, "admin service offer": true, "admin workload class put": false}
	for _, c := range tuiCatalog("/home/x/.local/share/magrathea", "/run/s.sock") {
		isBool, ok := want[c.Path]
		if !ok {
			continue
		}
		i := slices.IndexFunc(c.Flags, func(f tui.Flag) bool { return f.Name == "identity-strict" })
		if i < 0 || c.Flags[i].Bool != isBool {
			t.Errorf("%s: the flag identity-strict %v", c.Path, c.Flags)
		}
		delete(want, c.Path)
	}
	if len(want) != 0 {
		t.Errorf("not in the palette: %v", want)
	}
}

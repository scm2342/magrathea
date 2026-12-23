package consent

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

func reportingLimits() *signv1.ReportingGrant {
	return &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: ClassServices, Level: LevelAnonymous},
		{Name: ClassHealth}}}
}

// TestNormalizeReporting (plan 65 §3.1 to §3.3): the defaults, the order of the classes, and the ranges.
func TestNormalizeReporting(t *testing.T) {
	g, err := NormalizeReporting(reportingLimits())
	if err != nil {
		t.Fatal(err)
	}
	want := &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: ClassHealth, Level: LevelIdentified, RetentionMs: (90 * 24 * time.Hour).Milliseconds()},
		{Name: ClassServices, Level: LevelAnonymous, RetentionMs: (30 * 24 * time.Hour).Milliseconds()}},
		IntervalMs: (15 * time.Minute).Milliseconds(), MaxReportBytes: 16 << 10, MinGroup: 5, Target: "network"}
	if !proto.Equal(g, want) {
		t.Errorf("normalized: %v, want %v", g, want)
	}
	day := (24 * time.Hour).Milliseconds()
	for _, c := range []struct {
		name string
		edit func(*signv1.ReportingGrant)
		want string
	}{
		{"no class", func(g *signv1.ReportingGrant) { g.Classes = nil }, "at least one class"},
		{"unknown class", func(g *signv1.ReportingGrant) { g.Classes[0].Name = "traffic" }, "class \"traffic\""},
		{"two times", func(g *signv1.ReportingGrant) { g.Classes[1].Name = ClassServices }, "two times"},
		{"level", func(g *signv1.ReportingGrant) { g.Classes[0].Level = "secret" }, "level"},
		{"peers anonymous", func(g *signv1.ReportingGrant) {
			g.Classes = append(g.Classes, &signv1.ReportingClass{Name: ClassPeers, Level: LevelAnonymous})
		}, "only the level identified"},
		{"retention short", func(g *signv1.ReportingGrant) { g.Classes[0].RetentionMs = day / 2 }, "retention"},
		{"retention long", func(g *signv1.ReportingGrant) { g.Classes[1].RetentionMs = 91 * day }, "retention"},
		{"interval", func(g *signv1.ReportingGrant) { g.IntervalMs = time.Minute.Milliseconds() }, "interval"},
		{"size", func(g *signv1.ReportingGrant) { g.MaxReportBytes = 128 << 10 }, "largest report"},
		{"group", func(g *signv1.ReportingGrant) { g.MinGroup = 1 }, "group size"},
		{"end", func(g *signv1.ReportingGrant) { g.EndMs = -1 }, "end"},
	} {
		g := reportingLimits()
		c.edit(g)
		if _, err := NormalizeReporting(g); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// TestReportingText (plan 65 §3.3, A2-23, R-03): a summary of at most 5 lines first; each setting changes the text
// and the hash of the version; the check of the agent.
func TestReportingText(t *testing.T) {
	g, _ := NormalizeReporting(reportingLimits())
	text := ReportingText(g)
	summary, _, ok := strings.Cut(text, "\n\n")
	if !ok || strings.Count(summary, "\n") > 4 || !strings.HasPrefix(summary, "Summary: ") {
		t.Errorf("the summary:\n%s", summary)
	}
	for _, s := range []string{"each 15 minutes", "health (identified), services (anonymous)", "at most 90 days",
		"all devices of the network", "has no end", "at least 5 users", "No AI tool", "statistical protection"} {
		if !strings.Contains(text, s) {
			t.Errorf("the text has no %q:\n%s", s, text)
		}
	}
	hash := func(g *signv1.ReportingGrant) string {
		return string(HashVersion(&raftv1.DocumentVersion{DocumentId: "doc_1", Type: TypeReporting, Reporting: g,
			Text: ReportingText(g)}))
	}
	base := hash(g)
	for name, edit := range map[string]func(*signv1.ReportingGrant){
		"class":     func(g *signv1.ReportingGrant) { g.Classes = g.Classes[:1] },
		"level":     func(g *signv1.ReportingGrant) { g.Classes[1].Level = LevelIdentified },
		"retention": func(g *signv1.ReportingGrant) { g.Classes[0].RetentionMs -= 86400_000 },
		"interval":  func(g *signv1.ReportingGrant) { g.IntervalMs *= 2 },
		"size":      func(g *signv1.ReportingGrant) { g.MaxReportBytes *= 2 },
		"group":     func(g *signv1.ReportingGrant) { g.MinGroup++ },
		"viewers":   func(g *signv1.ReportingGrant) { g.Viewers = true },
		"mcp":       func(g *signv1.ReportingGrant) { g.Mcp = true },
		"end":       func(g *signv1.ReportingGrant) { g.EndMs = 1_900_000_000_000 },
		"target":    func(g *signv1.ReportingGrant) { g.Target = "group:staff" },
	} {
		n := proto.CloneOf(g)
		edit(n)
		if ReportingText(n) == text {
			t.Errorf("%s: the same text", name)
		}
		if hash(n) == base {
			t.Errorf("%s: the same hash", name)
		}
	}
	d := &apiv1.Document{Id: "doc_1", Type: TypeReporting, Target: "network", Generator: ReportingGenerator,
		Reporting: g, Text: ReportingGrantText("Our help desk.", g)}
	if err := CheckReportingText(d); err != nil {
		t.Error(err)
	}
	other := proto.CloneOf(g)
	other.Mcp = true
	d.Reporting = other // limits that the text does not have
	if err := CheckReportingText(d); err == nil {
		t.Error("the text of other limits is accepted")
	}
	d.Reporting, d.Target = g, "group:staff"
	if err := CheckReportingText(d); err == nil {
		t.Error("another target than the target of the limits is accepted")
	}
}

// TestReportingNarrower (plan 65 §3.3, question 565): the agent accepts a version that is narrower in each setting.
func TestReportingNarrower(t *testing.T) {
	o, _ := NormalizeReporting(reportingLimits())
	o.EndMs = 1_900_000_000_000
	if !ReportingNarrower(o, proto.CloneOf(o)) {
		t.Error("the same limits are not narrower")
	}
	for name, c := range map[string]struct {
		edit     func(*signv1.ReportingGrant)
		narrower bool
	}{
		"fewer classes": {func(g *signv1.ReportingGrant) { g.Classes = g.Classes[1:] }, true},
		"a new class": {func(g *signv1.ReportingGrant) {
			g.Classes = append(g.Classes, &signv1.ReportingClass{Name: ClassPeers, Level: LevelIdentified, RetentionMs: 86400_000})
		}, false},
		"identified → anonymous": {func(g *signv1.ReportingGrant) { g.Classes[0].Level = LevelAnonymous }, true},
		"anonymous → identified": {func(g *signv1.ReportingGrant) { g.Classes[1].Level = LevelIdentified }, false},
		"shorter retention":      {func(g *signv1.ReportingGrant) { g.Classes[0].RetentionMs /= 2 }, true},
		"longer interval":        {func(g *signv1.ReportingGrant) { g.IntervalMs *= 2 }, true},
		"shorter interval":       {func(g *signv1.ReportingGrant) { g.IntervalMs /= 3 }, false},
		"larger report":          {func(g *signv1.ReportingGrant) { g.MaxReportBytes *= 2 }, false},
		"larger group":           {func(g *signv1.ReportingGrant) { g.MinGroup *= 2 }, true},
		"smaller group":          {func(g *signv1.ReportingGrant) { g.MinGroup-- }, false},
		"viewers":                {func(g *signv1.ReportingGrant) { g.Viewers = true }, false},
		"mcp":                    {func(g *signv1.ReportingGrant) { g.Mcp = true }, false},
		"earlier end":            {func(g *signv1.ReportingGrant) { g.EndMs -= 1000 }, true},
		"later end":              {func(g *signv1.ReportingGrant) { g.EndMs += 1000 }, false},
		"no end":                 {func(g *signv1.ReportingGrant) { g.EndMs = 0 }, false},
		"another target":         {func(g *signv1.ReportingGrant) { g.Target = "group:staff" }, false},
	} {
		n := proto.CloneOf(o)
		c.edit(n)
		if got := ReportingNarrower(o, n); got != c.narrower {
			t.Errorf("%s: narrower %v, want %v", name, got, c.narrower)
		}
	}
}

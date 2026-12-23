package reports

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/consent"
)

func grant(classes ...string) *signv1.ReportingGrant {
	g := &signv1.ReportingGrant{}
	for i := 0; i < len(classes); i += 2 {
		g.Classes = append(g.Classes, &signv1.ReportingClass{Name: classes[i], Level: classes[i+1]})
	}
	n, err := consent.NormalizeReporting(g)
	if err != nil {
		panic(err)
	}
	return n
}

var connects = []connstat.Connect{
	{Peer: "10.0.0.1", DurationMs: 80, Path: connstat.PathDirect, Tries: 1},          // a server node
	{Peer: "10.0.0.7", DurationMs: 3000, Path: connstat.PathRelay, Tries: 3},         // a user device
	{Peer: "10.0.0.8", DurationMs: 400, Path: connstat.PathDirect, OldAddress: true}, // a user device
	{Peer: "10.0.0.9", Path: connstat.PathTimeout, Tries: 5},                         // a user device
}

var hosts = []*apiv1.ReportHost{{Ip4: "10.0.0.1", Kind: KindServerNode, Id: "nod_1"}}

func input(g *signv1.ReportingGrant) Input {
	return Input{Grant: g, VersionHash: []byte{1}, Seq: 7, Connects: connects, Hosts: hosts,
		Health: Health{Version: "0.53.0", Platform: "linux/amd64", Access: AccessOK, Certificate: CertValid}}
}

// TestBuildOnlyTheCopy: plan 65 §10, the agent sends only what its copy permits, at its levels, in separate reports.
func TestBuildOnlyTheCopy(t *testing.T) {
	g := grant(consent.ClassHealth, consent.LevelIdentified, consent.ClassServices, consent.LevelAnonymous,
		consent.ClassPeerKinds, consent.LevelAnonymous)
	rs := Build(input(g))
	if len(rs) != 2 || rs[0].GetLevel() != consent.LevelIdentified || rs[1].GetLevel() != consent.LevelAnonymous {
		t.Fatalf("reports: %v", rs)
	}
	if fmt.Sprint(Classes(rs[0])) != "[health]" || fmt.Sprint(Classes(rs[1])) != "[services peer-kinds]" {
		t.Fatalf("classes: %v %v", Classes(rs[0]), Classes(rs[1]))
	}
	if rs[0].GetSeq() != 7 || rs[1].GetSeq() != 8 {
		t.Errorf("seq: %d %d", rs[0].GetSeq(), rs[1].GetSeq())
	}
	if s := rs[1].GetServices(); len(s) != 1 || s[0].GetTarget() != "server-node:nod_1" || s[0].GetTimes().GetDirect()[0] != 1 {
		t.Errorf("services: %v", s)
	}
	pk := rs[1].GetPeerKinds()
	if pk.GetRelay()[bucket(3000)] != 1 || pk.GetDirect()[bucket(400)] != 1 || pk.GetTimeouts() != 1 ||
		pk.GetOldAddress() != 1 || pk.GetTries() != 8 {
		t.Errorf("peer-kinds: %v", pk)
	}
	if rs[0].GetHealth().GetTimes() != nil || rs[0].GetHealth().GetTunnels() != 4 {
		t.Errorf("health: %v", rs[0].GetHealth())
	}
	for _, r := range rs {
		if err := Check(r, g); err != nil {
			t.Errorf("Check: %v", err)
		}
	}
	// No peer in a report without the class peers.
	for _, r := range rs {
		b, _ := proto.Marshal(r)
		for _, p := range []string{"10.0.0.7", "10.0.0.8", "10.0.0.9"} {
			if contains(b, p) {
				t.Errorf("the report has the peer %s", p)
			}
		}
	}
	// A larger grant in the state does not change the report: only the copy counts.
	if rs := Build(input(grant(consent.ClassHealth, consent.LevelIdentified))); len(rs) != 1 || rs[0].GetServices() != nil {
		t.Errorf("a smaller copy: %v", rs)
	}
}

func contains(b []byte, s string) bool {
	for i := 0; i+len(s) <= len(b); i++ {
		if string(b[i:i+len(s)]) == s {
			return true
		}
	}
	return false
}

// TestCheck: plan 65 §10 (R-10), a class outside the accepted version, another level and a large report are refused.
func TestCheck(t *testing.T) {
	g := grant(consent.ClassHealth, consent.LevelIdentified, consent.ClassPeers, consent.LevelIdentified)
	rs := Build(input(g))
	if len(rs) != 1 || Check(rs[0], g) != nil {
		t.Fatalf("reports: %v", rs)
	}
	other := grant(consent.ClassHealth, consent.LevelIdentified)
	if err := Check(rs[0], other); err == nil {
		t.Error("the class peers outside the version")
	}
	anon := grant(consent.ClassHealth, consent.LevelAnonymous, consent.ClassPeers, consent.LevelIdentified)
	if err := Check(&signv1.DeviceReport{Level: consent.LevelIdentified, Health: rs[0].GetHealth()}, anon); err == nil {
		t.Error("health identified under a version with health anonymous")
	}
	bad := proto.Clone(rs[0]).(*signv1.DeviceReport)
	bad.Health.Version = "0.53 and some text"
	if Check(bad, g) == nil {
		t.Error("free text in the version")
	}
	bad = proto.Clone(rs[0]).(*signv1.DeviceReport)
	bad.Peers[0].Target = "laptop-of-eve"
	if Check(bad, g) == nil {
		t.Error("a name as the target of peers")
	}
	bad = proto.Clone(rs[0]).(*signv1.DeviceReport)
	bad.Peers[0].Times.Direct = bad.Peers[0].Times.Direct[:3]
	if Check(bad, g) == nil {
		t.Error("a histogram with other buckets")
	}
	if Check(&signv1.DeviceReport{Level: consent.LevelIdentified}, g) == nil {
		t.Error("a report without a class")
	}
	// The size.
	many := Input{Grant: g, Health: Health{Access: AccessOK, Certificate: CertValid}}
	for i := range 150 {
		many.Connects = append(many.Connects, connstat.Connect{Peer: fmt.Sprintf("10.0.%d.%d", i/200, i%200+1),
			Path: connstat.PathDirect, DurationMs: 50})
	}
	big := Build(many)[0]
	if proto.Size(big) > int(g.GetMaxReportBytes()) {
		t.Errorf("Build made %d bytes (at most %d)", proto.Size(big), g.GetMaxReportBytes())
	}
	small := proto.Clone(g).(*signv1.ReportingGrant)
	small.MaxReportBytes = consent.MinReportBytes
	if err := Check(big, small); err == nil && proto.Size(big) > consent.MinReportBytes {
		t.Error("a report over the size of the version")
	}
}

// TestWindow: plan 65 §10, nothing below the minimum group size of users in a cell; one user with two devices counts
// once; a service of one user goes into other; no user is in the result.
func TestWindow(t *testing.T) {
	w := NewWindow(DayOf(time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)), "doc_1", []byte{1})
	g := grant(consent.ClassHealth, consent.LevelAnonymous, consent.ClassServices, consent.LevelAnonymous,
		consent.ClassPeerKinds, consent.LevelAnonymous)
	for u := range 3 {
		for range 2 { // two devices of each user
			for _, r := range Build(input(g)) {
				w.Add(fmt.Sprintf("usr_%d", u), r)
			}
		}
	}
	// A service that only one user uses.
	w.Add("usr_9", &signv1.DeviceReport{Level: consent.LevelAnonymous, Services: []*signv1.ReportCell{
		{Target: "service:dsv_1", Times: NewHistogram()}}})
	out := w.Close(3)
	byClass := map[string]int{}
	for _, c := range out.GetClasses() {
		for _, cell := range c.GetCells() {
			if cell.GetUsers() < 3 {
				t.Errorf("%s %s: %d users", c.GetName(), cell.GetTarget(), cell.GetUsers())
			}
			if cell.GetTarget() == "service:dsv_1" {
				t.Error("the service of one user is shown")
			}
		}
		byClass[c.GetName()] = len(c.GetCells())
		if c.GetName() == consent.ClassServices && c.GetHidden() != 1 {
			t.Errorf("services: %d hidden", c.GetHidden())
		}
	}
	if byClass[consent.ClassPeerKinds] != 1 || byClass[consent.ClassServices] != 1 || byClass[consent.ClassHealth] != 4 {
		t.Errorf("cells: %v", byClass)
	}
	for _, c := range out.GetClasses() {
		for _, cell := range c.GetCells() {
			if cell.GetTarget() == TargetUserDevice && cell.GetUsers() != 3 {
				t.Errorf("two devices of a user counted twice: %d", cell.GetUsers())
			}
		}
	}
	b, _ := proto.Marshal(out)
	if contains(b, "usr_") {
		t.Error("a user in the window")
	}
	// A size of 4: the services together have 4 users (other), the other cells are hidden.
	for _, c := range w.Close(4).GetClasses() {
		switch c.GetName() {
		case consent.ClassServices:
			if len(c.GetCells()) != 1 || c.GetCells()[0].GetTarget() != TargetOther || c.GetCells()[0].GetUsers() != 4 {
				t.Errorf("services with a size of 4: %v", c)
			}
		default:
			if len(c.GetCells()) != 0 || c.GetHidden() == 0 {
				t.Errorf("%s with a size of 4: %v", c.GetName(), c)
			}
		}
	}
}

// TestWindowNoComplement (S-488, SR-2026-12-23): the histogram of a report of health is only in the cell of its
// version; the cells of the platform have only the count of users. Else the difference of two shown cells is the
// histogram of the users of a hidden cell (5 users of linux shown, 1 user of android hidden, all of one version).
func TestWindowNoComplement(t *testing.T) {
	w := NewWindow(DayOf(time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)), "doc_1", []byte{1})
	times := NewHistogram()
	add(times, connstat.Connect{DurationMs: 70, Path: connstat.PathDirect})
	for u := range 6 {
		platform := "linux/amd64"
		if u == 5 {
			platform = "android/arm64"
		}
		w.Add(fmt.Sprintf("usr_%d", u), &signv1.DeviceReport{Level: consent.LevelAnonymous, Health: &signv1.ReportHealth{
			Version: "0.53.0", Platform: platform, Access: AccessOK, Certificate: CertValid, Times: times}})
	}
	sum := func(h *signv1.ReportHistogram) (n uint32) {
		for _, v := range append(h.GetDirect(), h.GetRelay()...) {
			n += v
		}
		return n + h.GetTimeouts()
	}
	for _, c := range w.Close(5).GetClasses() {
		for _, cell := range c.GetCells() {
			has := sum(cell.GetTimes()) > 0
			if strings.HasPrefix(cell.GetTarget(), "version:") != has {
				t.Errorf("%s: a histogram %v", cell.GetTarget(), has)
			}
		}
	}
}

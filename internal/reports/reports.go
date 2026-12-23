// Package reports has the rules of the reports of the devices under a reporting grant (release 0.53, plan 65 §3.4,
// §3.6): the agent builds them from its copy of the grant, a server node checks them against the version that the
// state has as accepted, and the leader adds the anonymous ones to the open window of the day. A report has no free
// text: only numbers, enumerations and IDs (R-13).
package reports

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/consent"
)

// Bounds are the upper bounds of the buckets of the times in milliseconds; the last bucket has the longer times
// (A2-27: fixed buckets, so that the cells of all devices add up).
var Bounds = []int64{100, 250, 500, 1000, 2500, 5000, 10000}

// Buckets is the number of the buckets of a histogram.
var Buckets = len(Bounds) + 1

// The kinds of the hosts that are not devices of users (plan 65 §3.1, S2-09).
const (
	KindServerNode      = "server-node"
	KindGateway         = "gateway"
	KindExitNode        = "exit-node"
	KindServiceDevice   = "service-device"
	KindService         = "service"
	KindUnmanaged       = "unmanaged"
	KindWireGuardBridge = "wireguard-bridge"
	// TargetUserDevice is the only target of the class peer-kinds; TargetOther is the cell of the small cells.
	TargetUserDevice = "user-device"
	TargetOther      = "other"
)

// HostKinds are the kinds of ReportHost.
var HostKinds = []string{KindServerNode, KindGateway, KindExitNode, KindServiceDevice, KindService, KindUnmanaged,
	KindWireGuardBridge}

// The states of the class health.
const (
	AccessOK                = "ok"
	AccessRestricted        = "restricted"
	CertValid               = "valid"
	CertExpiring            = "expiring"
	CertExpired             = "expired"
	maxTargets              = 200 // the most cells of one class in a report
	maxVersion              = 40
	maxPlatform             = 40
	maxCount         uint32 = 100000 // the largest count of one bucket in a report
)

var (
	versionRE  = regexp.MustCompile(`^v?[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.]+)?(\+[0-9A-Za-z.]+)?$`)
	platformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
	idRE       = regexp.MustCompile(`^[a-z0-9]+_[0-9A-Za-z]+$`)
)

// CleanVersion returns the version in the format of a report (empty: another format, for example a build of a
// developer).
func CleanVersion(v string) string {
	if len(v) > maxVersion || !versionRE.MatchString(v) {
		return ""
	}
	return v
}

// bucket returns the bucket of a time.
func bucket(ms int64) int {
	for i, b := range Bounds {
		if ms <= b {
			return i
		}
	}
	return len(Bounds)
}

// NewHistogram returns an empty histogram.
func NewHistogram() *signv1.ReportHistogram {
	return &signv1.ReportHistogram{Direct: make([]uint32, Buckets), Relay: make([]uint32, Buckets)}
}

// add counts one connect.
func add(h *signv1.ReportHistogram, c connstat.Connect) {
	h.Tries += uint32(min(max(c.Tries, 0), 1000)) // #nosec G115 -- bounded
	switch c.Path {
	case connstat.PathDirect:
		h.Direct[bucket(c.DurationMs)]++
		if c.OldAddress {
			h.OldAddress++
		}
	case connstat.PathRelay:
		h.Relay[bucket(c.DurationMs)]++
	default:
		h.Timeouts++
	}
}

// Merge adds the counts of b to a (both with Buckets buckets).
func Merge(a, b *signv1.ReportHistogram) {
	for i := range min(len(a.GetDirect()), len(b.GetDirect())) {
		a.Direct[i] += b.Direct[i]
	}
	for i := range min(len(a.GetRelay()), len(b.GetRelay())) {
		a.Relay[i] += b.Relay[i]
	}
	a.Timeouts += b.GetTimeouts()
	a.Tries += b.GetTries()
	a.OldAddress += b.GetOldAddress()
}

// Health is the data of the class health that the agent has.
type Health struct {
	Version, Platform, Access, Certificate string
	// Times: the histogram of the hour before is due (the first report of each hour).
	Times bool
	Hour  []connstat.Connect // the connects of the hour before
}

// Input is what the agent gives to Build.
type Input struct {
	Grant       *signv1.ReportingGrant // the copy of the agent: the classes, the levels and the size
	VersionHash []byte
	Seq         uint64 // the sequence number of the first report; the second gets Seq+1
	Connects    []connstat.Connect
	Hosts       []*apiv1.ReportHost // the hosts that are not devices of users (the bundle)
	Health      Health
}

// Build returns the reports of the classes of the copy: one for the identified classes and one for the anonymous
// classes (R-11), each at most the size of the copy (the cells that do not fit stay out). A class that the copy does
// not have is never in a report.
func Build(in Input) []*signv1.DeviceReport {
	hosts := map[string]*apiv1.ReportHost{}
	for _, h := range in.Hosts {
		hosts[h.GetIp4()] = h
	}
	var out []*signv1.DeviceReport
	seq := in.Seq
	for _, level := range []string{consent.LevelIdentified, consent.LevelAnonymous} {
		r := &signv1.DeviceReport{VersionHash: in.VersionHash, Level: level}
		any := false
		for _, c := range in.Grant.GetClasses() {
			if c.GetLevel() != level {
				continue
			}
			any = true
			switch c.GetName() {
			case consent.ClassHealth:
				r.Health = health(in)
			case consent.ClassServices:
				r.Services = cells(in.Connects, func(c connstat.Connect) string {
					if h := hosts[c.Peer]; h != nil {
						return h.GetKind() + ":" + h.GetId()
					}
					return ""
				})
			case consent.ClassPeerKinds:
				h := NewHistogram()
				for _, c := range in.Connects {
					if hosts[c.Peer] == nil {
						add(h, c)
					}
				}
				r.PeerKinds = h
			case consent.ClassPeers:
				r.Peers = cells(in.Connects, func(c connstat.Connect) string { return c.Peer })
			}
		}
		if !any {
			continue
		}
		r.Seq = seq
		seq++
		fit(r, int(in.Grant.GetMaxReportBytes()))
		out = append(out, r)
	}
	return out
}

func health(in Input) *signv1.ReportHealth {
	h := &signv1.ReportHealth{Version: in.Health.Version, Platform: in.Health.Platform,
		Tunnels: uint32(min(len(in.Connects), int(maxCount))), // #nosec G115 -- bounded
		Access:  in.Health.Access, Certificate: in.Health.Certificate}
	if in.Health.Times {
		h.Times = NewHistogram()
		for _, c := range in.Health.Hour {
			add(h.Times, c)
		}
	}
	return h
}

// cells makes one cell for each target (empty: not in the class), sorted by the target.
func cells(cs []connstat.Connect, target func(connstat.Connect) string) []*signv1.ReportCell {
	by := map[string]*signv1.ReportCell{}
	for _, c := range cs {
		t := target(c)
		if t == "" {
			continue
		}
		cell := by[t]
		if cell == nil {
			cell = &signv1.ReportCell{Target: t, Times: NewHistogram()}
			by[t] = cell
		}
		add(cell.Times, c)
	}
	out := make([]*signv1.ReportCell, 0, len(by))
	for _, c := range by {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b *signv1.ReportCell) int { return strings.Compare(a.GetTarget(), b.GetTarget()) })
	if len(out) > maxTargets {
		out = out[:maxTargets]
	}
	return out
}

// fit removes cells from the end until the report has at most limit bytes.
func fit(r *signv1.DeviceReport, limit int) {
	for proto.Size(r) > limit {
		switch {
		case len(r.Peers) > 0:
			r.Peers = r.Peers[:len(r.Peers)-1]
		case len(r.Services) > 0:
			r.Services = r.Services[:len(r.Services)-1]
		default:
			return // the fixed fields are always smaller than the smallest limit
		}
	}
}

// Classes returns the classes of a report.
func Classes(r *signv1.DeviceReport) []string {
	var out []string
	if r.GetHealth() != nil {
		out = append(out, consent.ClassHealth)
	}
	if r.GetServices() != nil {
		out = append(out, consent.ClassServices)
	}
	if r.GetPeerKinds() != nil {
		out = append(out, consent.ClassPeerKinds)
	}
	if r.GetPeers() != nil {
		out = append(out, consent.ClassPeers)
	}
	return out
}

// Check checks a report against the version of the grant that the state has as accepted for the device (plan 65
// §3.6, R-10): the size, the level, the classes of this level in the version, and the format of each field. It
// does not check the sequence number and the rate (the server node).
func Check(r *signv1.DeviceReport, g *signv1.ReportingGrant) error {
	if n := proto.Size(r); n > int(g.GetMaxReportBytes()) {
		return fmt.Errorf("the report has %d bytes (at most %d)", n, g.GetMaxReportBytes())
	}
	if r.GetLevel() != consent.LevelIdentified && r.GetLevel() != consent.LevelAnonymous {
		return fmt.Errorf("the level %q", r.GetLevel())
	}
	classes := Classes(r)
	if len(classes) == 0 {
		return errors.New("a report without a class")
	}
	for _, name := range classes {
		c := consent.ReportingClassOf(g, name)
		if c == nil || c.GetLevel() != r.GetLevel() {
			return fmt.Errorf("the class %s at the level %s is not in the version", name, r.GetLevel())
		}
	}
	if h := r.GetHealth(); h != nil {
		switch {
		case h.GetVersion() != "" && (len(h.GetVersion()) > maxVersion || !versionRE.MatchString(h.GetVersion())):
			return errors.New("health: the version")
		case h.GetPlatform() != "" && (len(h.GetPlatform()) > maxPlatform || !platformRE.MatchString(h.GetPlatform())):
			return errors.New("health: the platform")
		case h.GetAccess() != AccessOK && h.GetAccess() != AccessRestricted:
			return errors.New("health: the access")
		case h.GetCertificate() != CertValid && h.GetCertificate() != CertExpiring && h.GetCertificate() != CertExpired:
			return errors.New("health: the certificate")
		case h.GetTunnels() > maxCount:
			return errors.New("health: the tunnels")
		}
		if h.GetTimes() != nil {
			if err := checkHistogram(h.GetTimes()); err != nil {
				return fmt.Errorf("health: %w", err)
			}
		}
	}
	if err := checkCells(r.GetServices(), func(t string) bool {
		kind, id, ok := strings.Cut(t, ":")
		return ok && slices.Contains(HostKinds, kind) && len(id) <= 64 && idRE.MatchString(id)
	}); err != nil {
		return fmt.Errorf("services: %w", err)
	}
	if r.GetPeerKinds() != nil {
		if err := checkHistogram(r.GetPeerKinds()); err != nil {
			return fmt.Errorf("peer-kinds: %w", err)
		}
	}
	if err := checkCells(r.GetPeers(), func(t string) bool {
		a, err := netip.ParseAddr(t)
		return err == nil && a.String() == t
	}); err != nil {
		return fmt.Errorf("peers: %w", err)
	}
	return nil
}

func checkCells(cs []*signv1.ReportCell, target func(string) bool) error {
	if len(cs) > maxTargets {
		return fmt.Errorf("%d cells (at most %d)", len(cs), maxTargets)
	}
	for i, c := range cs {
		if !target(c.GetTarget()) || (i > 0 && cs[i-1].GetTarget() >= c.GetTarget()) {
			return fmt.Errorf("the target %q", c.GetTarget())
		}
		if err := checkHistogram(c.GetTimes()); err != nil {
			return err
		}
	}
	return nil
}

func checkHistogram(h *signv1.ReportHistogram) error {
	if h == nil || len(h.GetDirect()) != Buckets || len(h.GetRelay()) != Buckets {
		return fmt.Errorf("a histogram without %d buckets", Buckets)
	}
	for _, v := range append(slices.Clone(h.GetDirect()), h.GetRelay()...) {
		if v > maxCount {
			return errors.New("a count of a histogram")
		}
	}
	if h.GetTimeouts() > maxCount || h.GetOldAddress() > maxCount || h.GetTries() > 1000*maxCount {
		return errors.New("a count of a histogram")
	}
	return nil
}

package consent

// The reporting grant (release 0.53, plan 65 §3, ADR-0096): the device sends defined data classes on a schedule. The
// limits are in the hash of the version; the generator makes the text of the limits, with a summary first (A2-23).
// The state machine and the agent use the same rules.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

const (
	// TypeReporting is the reporting grant (plan 65 §3): one for each network, accepted by the device.
	TypeReporting = "reporting"
	// ReportingGenerator is the version of the text of the limits (ReportingText). A new text is a new version.
	ReportingGenerator = 1
)

// The classes and the levels of a reporting grant (plan 65 §3.1, §3.2).
const (
	ClassHealth     = "health"
	ClassServices   = "services"
	ClassPeerKinds  = "peer-kinds"
	ClassPeers      = "peers"
	LevelIdentified = "identified"
	LevelAnonymous  = "anonymous"
)

// ReportingClasses are the classes in their order.
var ReportingClasses = []string{ClassHealth, ClassServices, ClassPeerKinds, ClassPeers}

// The limits of a reporting grant (plan 65 §3.3).
const (
	DefaultReportInterval = 15 * time.Minute
	MinReportInterval     = 5 * time.Minute
	MaxReportInterval     = 24 * time.Hour
	DefaultReportBytes    = 16 << 10
	MinReportBytes        = 4 << 10
	MaxReportBytes        = 64 << 10
	DefaultMinGroup       = 5
	MinMinGroup           = 2
	MaxMinGroup           = 1000
	MinRetention          = 24 * time.Hour
)

// MaxRetention is the longest retention of each class (also its default).
var MaxRetention = map[string]time.Duration{
	ClassHealth:    90 * 24 * time.Hour,
	ClassServices:  30 * 24 * time.Hour,
	ClassPeerKinds: 30 * 24 * time.Hour,
	ClassPeers:     7 * 24 * time.Hour,
}

// NormalizeReporting returns the limits with the defaults for the zero values and the classes sorted, or an error
// for a limit outside its range. The state machine stores and hashes the normalized limits.
func NormalizeReporting(g *signv1.ReportingGrant) (*signv1.ReportingGrant, error) {
	out := &signv1.ReportingGrant{IntervalMs: g.GetIntervalMs(), MaxReportBytes: g.GetMaxReportBytes(),
		MinGroup: g.GetMinGroup(), Viewers: g.GetViewers(), Mcp: g.GetMcp(), EndMs: g.GetEndMs(), Target: g.GetTarget()}
	if len(g.GetClasses()) == 0 {
		return nil, fmt.Errorf("select at least one class (%s)", strings.Join(ReportingClasses, ", "))
	}
	seen := map[string]bool{}
	for _, c := range g.GetClasses() {
		limit, ok := MaxRetention[c.GetName()]
		if !ok {
			return nil, fmt.Errorf("class %q (%s)", c.GetName(), strings.Join(ReportingClasses, ", "))
		}
		if seen[c.GetName()] {
			return nil, fmt.Errorf("class %s two times", c.GetName())
		}
		seen[c.GetName()] = true
		n := &signv1.ReportingClass{Name: c.GetName(), Level: c.GetLevel(), RetentionMs: c.GetRetentionMs()}
		switch {
		case n.Level == "":
			n.Level = LevelIdentified
		case n.Level != LevelIdentified && n.Level != LevelAnonymous:
			return nil, fmt.Errorf("class %s: level %q (identified or anonymous)", n.Name, n.Level)
		}
		if n.Name == ClassPeers && n.Level != LevelIdentified { // R-09
			return nil, errors.New("the class peers has only the level identified")
		}
		if n.RetentionMs == 0 {
			n.RetentionMs = limit.Milliseconds()
		}
		if n.RetentionMs < MinRetention.Milliseconds() || n.RetentionMs > limit.Milliseconds() {
			return nil, fmt.Errorf("class %s: the retention must be %s to %s", n.Name, Words(MinRetention), Words(limit))
		}
		out.Classes = append(out.Classes, n)
	}
	slices.SortFunc(out.Classes, func(a, b *signv1.ReportingClass) int {
		return slices.Index(ReportingClasses, a.GetName()) - slices.Index(ReportingClasses, b.GetName())
	})
	if out.IntervalMs == 0 {
		out.IntervalMs = DefaultReportInterval.Milliseconds()
	}
	if out.IntervalMs < MinReportInterval.Milliseconds() || out.IntervalMs > MaxReportInterval.Milliseconds() {
		return nil, fmt.Errorf("the interval must be %s to %s", Words(MinReportInterval), Words(MaxReportInterval))
	}
	if out.MaxReportBytes == 0 {
		out.MaxReportBytes = DefaultReportBytes
	}
	if out.MaxReportBytes < MinReportBytes || out.MaxReportBytes > MaxReportBytes {
		return nil, fmt.Errorf("the largest report must be %d to %d KiB", MinReportBytes>>10, MaxReportBytes>>10)
	}
	if out.MinGroup == 0 {
		out.MinGroup = DefaultMinGroup
	}
	if out.MinGroup < MinMinGroup || out.MinGroup > MaxMinGroup {
		return nil, fmt.Errorf("the minimum group size must be %d to %d", MinMinGroup, MaxMinGroup)
	}
	if out.EndMs < 0 {
		return nil, errors.New("the end of the grant must be a time, or 0 (no end)")
	}
	if out.Target == "" {
		out.Target = "network"
	}
	return out, nil
}

// ReportingClassOf returns the class of the limits (nil: not in the grant).
func ReportingClassOf(g *signv1.ReportingGrant, name string) *signv1.ReportingClass {
	for _, c := range g.GetClasses() {
		if c.GetName() == name {
			return c
		}
	}
	return nil
}

// ReportingNarrower reports whether the limits n are the same as o or narrower in each setting (plan 65 §3.3,
// question 565): fewer classes, identified to anonymous, a shorter retention, a longer interval, a smaller report, a
// larger group size, fewer readers, MCP off, an earlier end, the same target. The agent accepts such a version
// itself.
func ReportingNarrower(o, n *signv1.ReportingGrant) bool {
	if o == nil || n == nil || n.GetTarget() != o.GetTarget() {
		return false
	}
	for _, c := range n.GetClasses() {
		oc := ReportingClassOf(o, c.GetName())
		if oc == nil || c.GetRetentionMs() > oc.GetRetentionMs() ||
			(c.GetLevel() == LevelIdentified && oc.GetLevel() != LevelIdentified) {
			return false
		}
	}
	switch {
	case n.GetIntervalMs() < o.GetIntervalMs(), n.GetMaxReportBytes() > o.GetMaxReportBytes(),
		n.GetMinGroup() < o.GetMinGroup(), n.GetViewers() && !o.GetViewers(), n.GetMcp() && !o.GetMcp():
		return false
	case o.GetEndMs() != 0 && (n.GetEndMs() == 0 || n.GetEndMs() > o.GetEndMs()):
		return false
	}
	return true
}

// reportingFields are the fields of each class in the words of each generator version (R-17). Do not change the words
// of a version: the agents check the text of a grant against them.
var reportingFields = map[uint32]map[string]string{
	1: {
		ClassHealth: "the health of the device: the version and the platform of Magrathea, the number of new tunnels, " +
			"once each hour a histogram of the times until the new tunnels of the hour carried traffic (without a " +
			"device or an address), the state of the access and of the certificate",
		ClassServices: "the new tunnels to the hosts that are not devices of users (the server nodes, the gateways, " +
			"the exit nodes, the service devices, the services and the WireGuard bridges): for each host its kind and " +
			"its ID, the time until the tunnel carried traffic, the path (direct, a relay, no answer) and the " +
			"handshake tries. These values show when this device used a service",
		ClassPeerKinds: "the new tunnels to the devices of users: for each one only the kind \"user device\" (not the " +
			"device), the time until the tunnel carried traffic, the path and the handshake tries",
		ClassPeers: "the new tunnels to each device: for each one the device, the time until the tunnel carried " +
			"traffic, the path and the handshake tries. These values show which devices this device talks to, and when",
	},
}

// reportingReaders are the readers of the identified values of each class (plan 65 §4).
var reportingReaders = map[string]string{
	ClassHealth:    "owners, admins and the users with the role debugger",
	ClassServices:  "owners, admins and the users with the role debugger",
	ClassPeerKinds: "the users with the role debugger",
	ClassPeers:     "owners, admins and viewers (the readers of the live paths)",
}

// ReportingText is the text of the limits of the current generator version: the same text for the same limits.
func ReportingText(g *signv1.ReportingGrant) string {
	return ReportingTextVersion(g, ReportingGenerator)
}

// ReportingTextVersion is the text of the limits in the generator version: a summary of at most 5 lines, then the
// sections.
func ReportingTextVersion(g *signv1.ReportingGrant, generator uint32) string {
	fields := reportingFields[generator]
	var b strings.Builder
	interval := Words(time.Duration(g.GetIntervalMs()) * time.Millisecond)
	var classes []string
	var longest int64
	for _, c := range g.GetClasses() {
		classes = append(classes, c.GetName()+" ("+c.GetLevel()+")")
		longest = max(longest, c.GetRetentionMs())
	}
	target := "all devices of the network"
	if name, ok := strings.CutPrefix(g.GetTarget(), "group:"); ok {
		target = "the devices of the group " + name
	}
	// The summary (A2-23).
	fmt.Fprintf(&b, "Summary: this device sends a report each %s to the server nodes of the network: %s.\n", interval,
		strings.Join(classes, ", "))
	fmt.Fprintf(&b, "The server nodes keep the data for at most %s. Admins can read it; identified data names this "+
		"device and its user.\n", Words(time.Duration(longest)*time.Millisecond))
	fmt.Fprintf(&b, "This grant is for %s. %s\n", target, grantEndText(g.GetEndMs()))
	b.WriteString("\nThe data of each report (only numbers, states and IDs; never the content of your traffic, the " +
		"ports, the DNS names or the addresses in the internet of other devices):\n")
	for _, c := range g.GetClasses() {
		fmt.Fprintf(&b, "- %s: %s. Kept for %s.\n", c.GetName(), fields[c.GetName()],
			Words(time.Duration(c.GetRetentionMs())*time.Millisecond))
	}
	fmt.Fprintf(&b, "A report is at most %d KiB.\n", g.GetMaxReportBytes()>>10)
	b.WriteString("\nThe levels:\n")
	b.WriteString("- identified: the server nodes keep the values of this device, with the device and its user.\n")
	fmt.Fprintf(&b, "- anonymous: the server nodes keep only statistics of each day, without the device and the user; "+
		"a statistic is shown only when at least %d users contributed to it. Anonymous data is a statistical "+
		"protection, not a guarantee: a person with other knowledge can sometimes relate a value to a device.\n",
		g.GetMinGroup())
	b.WriteString("\nWho can read the data:\n")
	stats := "owners and admins"
	if g.GetViewers() {
		stats = "owners, admins and viewers"
	}
	fmt.Fprintf(&b, "- the statistics: %s.\n", stats)
	for _, c := range g.GetClasses() {
		if c.GetLevel() == LevelIdentified {
			fmt.Fprintf(&b, "- the identified values of %s: %s.\n", c.GetName(), reportingReaders[c.GetName()])
		}
	}
	b.WriteString("- you: all data of your own devices.\n")
	if g.GetMcp() {
		b.WriteString("A reader can also read the data through an AI tool (an MCP session); the data then goes to the " +
			"provider of the tool.\n")
	} else {
		b.WriteString("No AI tool (MCP session) can read the data.\n")
	}
	b.WriteString("Each read of identified data is in the audit log, and you can see who read the data of your " +
		"devices. You can withdraw this grant at each time; when an admin requires this grant, this device then loses " +
		"the access to the network at once.\n")
	return b.String()
}

// ReportingGrantText is the text of a version of a reporting grant: the own text of the admin (can be empty), then
// the text of the limits.
func ReportingGrantText(own string, g *signv1.ReportingGrant) string {
	if own == "" {
		return ReportingText(g)
	}
	return strings.TrimRight(own, "\n") + "\n\n" + ReportingText(g)
}

// CheckReportingText checks that the text of a reporting grant ends with the text of its limits, and that the limits
// are normalized: the user reads the limits that the agent enforces.
func CheckReportingText(d *apiv1.Document) error {
	if _, ok := reportingFields[d.GetGenerator()]; !ok || d.GetReporting() == nil {
		return fmt.Errorf("the reporting grant %s: generator %d (this release knows 1 to %d)", d.GetId(),
			d.GetGenerator(), ReportingGenerator)
	}
	n, err := NormalizeReporting(d.GetReporting())
	if err != nil || !proto.Equal(n, d.GetReporting()) {
		return fmt.Errorf("the reporting grant %s: the limits are not valid: %v", d.GetId(), err)
	}
	if n.GetTarget() != d.GetTarget() {
		return fmt.Errorf("the reporting grant %s: the target %s is not the target of its limits", d.GetId(), d.GetTarget())
	}
	if !strings.HasSuffix(d.GetText(), ReportingTextVersion(d.GetReporting(), d.GetGenerator())) {
		return fmt.Errorf("the reporting grant %s: the text does not have the text of its limits", d.GetId())
	}
	return nil
}

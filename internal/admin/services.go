package admin

// The services of devices (plan 61): the view and the operations for the frontends. The functions take the lists of
// the frontend (the hosts, the groups, the profiles), so that the CLI, the web GUI, the TUI and MCP make the same
// operations.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// DeviceServices returns the gate, the services and the offers (a read role); removed: also the removed services.
func (c *Client) DeviceServices(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error) {
	var out *apiv1.ListDeviceServicesResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListDeviceServices(ctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{Removed: removed}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// ServiceLookup has the lists that the operations of the services need.
type ServiceLookup struct {
	Hosts    []*apiv1.Device
	Groups   []*apiv1.Group
	Profiles []*apiv1.Profile
	NewID    func(prefix string) (string, error)
	// Offers are the current offers (ListDeviceServices): a change of an offer keeps the values of the fields that
	// the caller does not give (S-454).
	Offers []*apiv1.ServiceOfferInfo
}

func (l ServiceLookup) group(name string) (string, error) {
	for _, g := range l.Groups {
		if g.GetName() == name {
			return g.GetId(), nil
		}
	}
	return "", fmt.Errorf("no group %s", name)
}

func (l ServiceLookup) groupIDs(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		id, err := l.group(n)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// ServiceSpec is a service of an admin (PutService): the name, the names of the hosts (devices of profiles), the
// ports, the names of the groups and the names directly in the zone.
type ServiceSpec struct {
	Name      string
	Hosts     []string
	Ports     []uint32
	Groups    []string
	ZoneNames []string
	// Identity is the option identity of the caller (plan 64 §7); nil keeps the value of an existing service (a new
	// service: off). MCP never sets it (question 515).
	Identity *bool
	// IdentityStrict is the option identity: strict (plan 77 §4.6); nil keeps the value of an existing service (a new
	// service: off).
	IdentityStrict *bool
}

// PutServiceOp is the operation of a service of an admin: a change when an admin service with the name exists, else
// a new service.
func PutServiceOp(v *apiv1.ListDeviceServicesResponse, l ServiceLookup, s ServiceSpec) (*raftv1.PutService, error) {
	if s.Name == "" || len(s.Hosts) == 0 || len(s.Ports) == 0 {
		return nil, errors.New("a service needs a name, at least one host and at least one port")
	}
	op := &raftv1.PutService{Name: s.Name, Ports: sortedPorts(s.Ports), ZoneNames: sortedNames(s.ZoneNames)}
	for _, h := range s.Hosts {
		i := slices.IndexFunc(l.Hosts, func(d *apiv1.Device) bool {
			return d.GetName() == h && !d.GetServerNode() && d.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED
		})
		if i < 0 {
			return nil, fmt.Errorf("no device %s", h)
		}
		op.HostIds = append(op.HostIds, l.Hosts[i].GetId())
	}
	slices.Sort(op.HostIds)
	op.HostIds = slices.Compact(op.HostIds)
	var err error
	if op.Groups, err = l.groupIDs(s.Groups); err != nil {
		return nil, err
	}
	for _, sv := range v.GetServices() {
		if sv.GetSource() == "admin" && sv.GetName() == s.Name && sv.GetState() != "removed" {
			op.Id, op.Identity, op.IdentityStrict = sv.GetId(), sv.GetIdentity(), sv.GetIdentityStrict()
		}
	}
	if s.Identity != nil {
		op.Identity = *s.Identity
	}
	if s.IdentityStrict != nil {
		op.IdentityStrict = *s.IdentityStrict
	}
	if !op.Identity {
		if s.IdentityStrict != nil && *s.IdentityStrict {
			return nil, errors.New("identity: strict needs the option identity")
		}
		op.IdentityStrict = false // the state machine refuses identity: strict without the option
	}
	if op.Id == "" {
		if op.Id, err = l.NewID(ids.DeviceService); err != nil {
			return nil, err
		}
	}
	return op, nil
}

// ServiceOfferSpec is the offer of a profile or a group (PutServiceOffer). Exactly one of Profile and Group.
type ServiceOfferSpec struct {
	Profile, Group string
	Groups         []string // the names of the groups of the offer
	Own            bool
	Max            uint32
	Lifetime       time.Duration // 0: no end (only a profile)
	Approval       string        // admin or none
	ZoneNames      []string      // names and patterns (only a profile)
	Identity       bool          // the identity of the caller for the backends (plan 64 §7)
	IdentityStrict bool          // the identity only from the table of the callers (plan 77 §4.6)
	Clear          bool
	// Given has the fields that the caller gives (OfferGroups, OfferOwn, OfferMax, OfferLifetime, OfferApproval,
	// OfferZone, OfferIdentity, OfferIdentityStrict); nil: all of them.
	Given map[string]bool
}

// The fields of an offer for ServiceOfferSpec.Given.
const (
	OfferGroups   = "groups"
	OfferOwn      = "own"
	OfferMax      = "max"
	OfferLifetime = "lifetime"
	OfferApproval = "approval"
	OfferZone     = "zone"
	OfferIdentity = "identity"
	// OfferIdentityStrict is the option identity: strict (plan 77 §4.6).
	OfferIdentityStrict = "identity-strict"
)

// ServiceOfferOp is the operation of an offer.
func ServiceOfferOp(l ServiceLookup, s ServiceOfferSpec) (*raftv1.PutServiceOffer, error) {
	if (s.Profile == "") == (s.Group == "") {
		return nil, errors.New("an offer is of a profile or of a group")
	}
	op := &raftv1.PutServiceOffer{Clear: s.Clear}
	if s.Profile != "" {
		op.TargetKind = "profile"
		for _, p := range l.Profiles {
			if p.GetName() == s.Profile {
				op.TargetId = p.GetId()
			}
		}
		if op.TargetId == "" {
			return nil, fmt.Errorf("no profile %s", s.Profile)
		}
	} else {
		op.TargetKind = "group"
		var err error
		if op.TargetId, err = l.group(s.Group); err != nil {
			return nil, err
		}
	}
	if s.Clear {
		return op, nil
	}
	op.Own, op.Max, op.LifetimeMs, op.Approval = s.Own, s.Max, s.Lifetime.Milliseconds(), s.Approval
	op.Identity, op.IdentityStrict = s.Identity, s.IdentityStrict
	groups, zone := s.Groups, s.ZoneNames
	given := func(f string) bool { return s.Given == nil || s.Given[f] }
	i := slices.IndexFunc(l.Offers, func(o *apiv1.ServiceOfferInfo) bool {
		return o.GetTargetKind() == op.TargetKind && o.GetTargetId() == op.TargetId
	})
	if i >= 0 { // S-454: a change keeps the current values of the fields that are not given
		cur := l.Offers[i]
		if !given(OfferGroups) {
			groups = cur.GetGroups()
		}
		if !given(OfferOwn) {
			op.Own = cur.GetOwn()
		}
		if !given(OfferMax) {
			op.Max = cur.GetMax()
		}
		if !given(OfferLifetime) {
			op.LifetimeMs = cur.GetLifetimeMs()
		}
		if !given(OfferApproval) {
			op.Approval = cur.GetApproval()
		}
		if !given(OfferZone) {
			zone = cur.GetZoneNames()
		}
		if !given(OfferIdentity) {
			op.Identity = cur.GetIdentity()
		}
		if !given(OfferIdentityStrict) {
			op.IdentityStrict = cur.GetIdentityStrict()
		}
	} else { // a new offer: the defaults of question 518
		if !given(OfferMax) {
			op.Max = map[string]uint32{"profile": DefaultProfileOfferMax, "group": DefaultGroupOfferMax}[op.TargetKind]
		}
		if !given(OfferLifetime) && op.TargetKind == "group" {
			op.LifetimeMs = DefaultGroupOfferLifetime.Milliseconds()
		}
		if !given(OfferApproval) {
			op.Approval = "admin"
		}
	}
	if !op.Identity && !op.Own { // the state machine refuses identity: strict without the option identity or own
		if given(OfferIdentityStrict) && s.IdentityStrict {
			return nil, errors.New("identity: strict needs the option identity or the audience own")
		}
		op.IdentityStrict = false
	}
	op.ZoneNames = sortedNames(zone)
	var err error
	if op.Groups, err = l.groupIDs(groups); err != nil {
		return nil, err
	}
	return op, nil
}

// The defaults of a new offer (question 518): 5 services for a device of a profile; 3 services with at most 8 hours
// for a device of a user.
const (
	DefaultProfileOfferMax    = 5
	DefaultGroupOfferMax      = 3
	DefaultGroupOfferLifetime = 8 * time.Hour
)

// ServiceByRef returns the service with the ID, the name <service>.<host> of one of its identities (also with the
// zone), or the name (an admin service, or the only service with the name). Not a removed service.
func ServiceByRef(v *apiv1.ListDeviceServicesResponse, ref string) (*apiv1.DeviceServiceInfo, error) {
	var named []*apiv1.DeviceServiceInfo
	for _, sv := range v.GetServices() {
		if sv.GetState() == "removed" {
			continue
		}
		if sv.GetId() == ref {
			return sv, nil
		}
		for _, i := range sv.GetIdentities() {
			if i.GetName() == ref || (strings.Count(ref, ".") == 1 && strings.HasPrefix(i.GetName(), ref+".")) {
				return sv, nil
			}
		}
		if sv.GetName() == ref {
			named = append(named, sv)
		}
	}
	switch len(named) {
	case 0:
		return nil, fmt.Errorf("no service %s", ref)
	case 1:
		return named[0], nil
	}
	for _, sv := range named {
		if sv.GetSource() == "admin" {
			return sv, nil
		}
	}
	return nil, fmt.Errorf("more than one service %s: give <service>.<host> or the ID", ref)
}

// ApproveServiceOp is the approval of a waiting service with the content of the view (the approver saw it).
func ApproveServiceOp(s *apiv1.DeviceServiceInfo) (*raftv1.ApproveService, error) {
	if s.GetState() != "pending" {
		return nil, fmt.Errorf("the service %s does not wait for an approval (it is %s)", s.GetName(), s.GetState())
	}
	return &raftv1.ApproveService{Id: s.GetId(), Ports: s.GetPorts(), Groups: s.GetGroupIds(),
		ZoneNames: s.GetZoneNames()}, nil
}

// ServiceState is the state of a service for the lists: the state, or "stopped" for an active service of which no
// identity runs (the gate, the host or the offer).
func ServiceState(s *apiv1.DeviceServiceInfo) string {
	if s.GetState() != "active" {
		if s.GetState() == "pending" {
			return "pending (waits for an approver)"
		}
		return s.GetState()
	}
	for _, i := range s.GetIdentities() {
		if i.GetRuns() {
			return "active"
		}
	}
	return "active, not in the overlay (the gate, the host or the offer)"
}

// ServiceLines are the lines of a list of the gate, the offers and the services.
func ServiceLines(v *apiv1.ListDeviceServicesResponse) []string {
	out := []string{"Gate: " + v.GetMode()}
	for _, o := range v.GetOffers() {
		line := fmt.Sprintf("offer %s %s: groups %s, at most %d services, approval %s", o.GetTargetKind(),
			o.GetTargetName(), strings.Join(o.GetGroups(), ","), o.GetMax(), o.GetApproval())
		if o.GetLifetimeMs() > 0 {
			line += ", lifetime " + time.Duration(o.GetLifetimeMs()*int64(time.Millisecond)).String()
		}
		if len(o.GetZoneNames()) > 0 {
			line += ", zone names " + strings.Join(o.GetZoneNames(), ",")
		}
		if o.GetOwn() {
			line += ", own"
		}
		if o.GetIdentity() {
			line += ", identity of the caller"
		}
		if o.GetIdentityStrict() {
			line += ", " + StrictText
		}
		out = append(out, line)
	}
	if len(v.GetServices()) == 0 {
		return append(out, "No services.")
	}
	for _, s := range v.GetServices() {
		out = append(out, ServiceDetailLines(s)...)
	}
	return out
}

// ServiceDetailLines are the lines of one service: its ports, groups, names and end, and each identity.
func ServiceDetailLines(s *apiv1.DeviceServiceInfo) []string {
	var ports []string
	for _, p := range s.GetPorts() {
		ports = append(ports, strconv.FormatUint(uint64(p), 10))
	}
	line := fmt.Sprintf("service %s (%s, %s): ports %s, groups %s", s.GetName(), s.GetSource(), ServiceState(s),
		strings.Join(ports, ","), strings.Join(s.GetGroups(), ","))
	if len(s.GetZoneNames()) > 0 {
		line += ", zone names " + strings.Join(s.GetZoneNames(), ",")
	}
	if s.GetOwn() {
		line += ", own (the other devices of its user)"
	}
	if s.GetIdentity() {
		line += ", identity of the caller"
	}
	if s.GetIdentityStrict() {
		line += ", " + StrictText
	}
	switch {
	case s.GetEndMs() > 0 && s.GetState() == "stopped":
		line += ", stopped " + time.UnixMilli(s.GetEndMs()).UTC().Format(time.RFC3339)
	case s.GetEndMs() > 0:
		line += ", end " + time.UnixMilli(s.GetEndMs()).UTC().Format(time.RFC3339)
	case s.GetState() == "pending" && s.GetLifetimeMs() > 0:
		line += ", requested lifetime " + time.Duration(s.GetLifetimeMs()*int64(time.Millisecond)).String()
	}
	out := []string{line}
	for _, i := range s.GetIdentities() {
		l := fmt.Sprintf("  %s %s on %s: %s", i.GetName(), i.GetIp4(), i.GetHostName(), IdentityState(i))
		if i.GetSigningKey() {
			l += "; " + SigningKeyText
		}
		if id := IdentityText(IdentityKindService, ServiceIdentityStatus(i)); id != "" && id != "off" {
			l += "; the identity of the caller " + id // plan 74 step f
		}
		out = append(out, l)
	}
	return out
}

// StrictText says in the lists that a service, an offer or a workload class has the option identity: strict (plan 77
// §4.6).
const StrictText = "identity: strict"

// SigningKeyText says in the lists that an identity has a signing key (plan 71 §8).
const SigningKeyText = "it has a signing key (the signed identity of the caller for a TCP backend)"

// IdentityState is the state of a service identity for the lists: the capability, the key and the overlay, then the
// proxy that the host reports (S-430). "runs": in the overlay, and the proxy runs (or the host does not report it).
func IdentityState(i *apiv1.ServiceIdentityInfo) string {
	switch {
	case !i.GetCapable():
		return "the host does not report device/service-proxy"
	case !i.GetKey():
		return "waits for the key of the host"
	case !i.GetRuns():
		return "not in the overlay (host " + i.GetHostState() + ")"
	}
	if p := RunStateText(i.GetProxyState(), i.GetProxyReason(), i.GetProxyReportedMs()); p != "" {
		return "in the overlay, but the proxy " + p
	}
	return "runs"
}

// IdentityRuns reports whether the identity is in the overlay and its proxy runs (or the host does not report it).
func IdentityRuns(i *apiv1.ServiceIdentityInfo) bool {
	return i.GetCapable() && i.GetKey() && i.GetRuns() && (i.GetProxyState() == "" || i.GetProxyState() == "runs")
}

// RunStateText is the state of a process that its host reported (S-430), for example "fails: the start fails: …
// (reported …)"; empty when it runs or when the host does not report it.
func RunStateText(state, reason string, reported int64) string {
	switch state {
	case "", "runs":
		return ""
	case "unknown":
		return "is unknown: " + reason
	}
	out := state
	if reason != "" {
		out += ": " + reason
	}
	if reported > 0 {
		out += " (reported " + time.UnixMilli(reported).UTC().Format(time.RFC3339) + ")"
	}
	return out
}

func sortedPorts(p []uint32) []uint32 {
	out := slices.Clone(p)
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedNames(n []string) []string {
	out := slices.Clone(n)
	slices.Sort(out)
	return slices.Compact(out)
}

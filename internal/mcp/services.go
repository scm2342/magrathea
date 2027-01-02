package mcp

// The tools of the services of devices (release 0.51, plan 61 §10): the read list_services (admin service list and
// show) and the proposals of the gate, the services of the admins, the offers, the removal and the approval. A person
// approves each proposal. MCP has no tool that publishes a service on a device (question 515).

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// backendServices are the functions of the Backend for the services of devices (admin.Client has them).
type backendServices interface {
	DeviceServices(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error)
}

// addServices adds the tools of the services of devices.
func addServices(s *mcp.Server, t *tools) {
	addRead(s, "list_services", "The services of devices: the gate (off, profiles or all), the offers of"+
		" the profiles and the groups, and the services with their source (admin or device), state, ports, groups,"+
		" names directly in the zone, end, and their identities on the hosts (the name, the address, the key, and"+
		" whether the identity is in the overlay). A read role."+untrusted, t.listServices)
	addPropose(s, t, "propose_service_gate", "Propose the gate of the services of devices: off, profiles (only"+
		" devices of profiles) or all. To turn it on is critical."+proposeNote, false, t.proposeServiceGate)
	addPropose(s, t, "propose_service_put", "Propose a new service of an admin, or a change of one (the same name):"+
		" the devices of profiles that run it, its TCP ports, its destination-only groups and its names directly in"+
		" the zone. Risk high."+proposeNote, false, t.proposeServicePut)
	addPropose(s, t, "propose_service_remove", "Propose the removal of a service (by its name, <service>.<host> or"+
		" its ID): its identities end. Risk low."+proposeNote, true, t.proposeServiceRemove)
	addPropose(s, t, "propose_service_offer", "Propose the service offer of a profile or a group (the groups that a"+
		" service can have, the most services of one device, the lifetime, the approval, the names in the zone), or"+
		" its removal. Risk critical; medium to remove it."+proposeNote, false, t.proposeServiceOffer)
	addPropose(s, t, "propose_service_approve", "Propose the approval of a service that a device requested and that"+
		" waits, with its current content (ports, groups, names). Risk high."+proposeNote, false, t.proposeServiceApprove)
}

// ServiceList is the result of list_services.
type ServiceList struct {
	Gate     string         `json:"gate"`
	Offers   []ServiceOffer `json:"offers"`
	Services []Service      `json:"services"`
}

// ServiceOffer is an offer of list_services.
type ServiceOffer struct {
	Target    string   `json:"target"` // profile <name> or group <name>
	Groups    []string `json:"groups"`
	Own       bool     `json:"own"`
	Max       uint32   `json:"max"`
	Lifetime  string   `json:"lifetime,omitempty"`
	Approval  string   `json:"approval"`
	ZoneNames []string `json:"zone_names,omitempty"`
	Identity  bool     `json:"identity,omitempty"` // the backends get the identity of the caller (plan 64 §7)
	// IdentityStrict: the identity only from the table of the callers (plan 77 §4.6); MCP reads it and does not set it.
	IdentityStrict bool `json:"identity_strict,omitempty"`
}

// Service is a service of list_services.
type Service struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Source     string            `json:"source"`
	State      string            `json:"state"`
	Summary    string            `json:"summary"`
	Ports      []uint32          `json:"ports"`
	Groups     []string          `json:"groups"`
	ZoneNames  []string          `json:"zone_names,omitempty"`
	Created    string            `json:"created"`
	End        string            `json:"end,omitempty"` // a stopped service: the time of the stop
	Identities []ServiceIdentity `json:"identities"`
	Own        bool              `json:"own,omitempty"`         // the audience: the other devices of its user
	LifetimeMs int64             `json:"lifetime_ms,omitempty"` // the requested lifetime (0: the lifetime of the offer)
	// Identity: the backends get the identity of the caller (plan 64 §7); MCP reads it and does not set it.
	Identity bool `json:"identity,omitempty"`
	// IdentityStrict: the identity only from the table of the callers (plan 77 §4.6); MCP reads it and does not set it.
	IdentityStrict bool `json:"identity_strict,omitempty"`
}

// ServiceIdentity is the identity of a service on one host.
type ServiceIdentity struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	HostState string `json:"host_state"`
	Address4  string `json:"address4,omitempty"`
	Address6  string `json:"address6,omitempty"`
	Key       bool   `json:"key"`
	Capable   bool   `json:"capable"` // the host reports device/service-proxy
	Runs      bool   `json:"runs"`    // the identity is in the overlay
	// Plan 71: the host recorded a signing key: a TCP backend gets the signed identity of the caller.
	SigningKey bool `json:"signing_key,omitempty"`
	// S-430: the proxy that the host reports (runs, starts, fails, stopped, unknown; empty: not reported), why it does
	// not run, the time of the report, and the summary of the lists.
	ProxyState    string `json:"proxy_state,omitempty"`
	ProxyReason   string `json:"proxy_reason,omitempty"`
	ProxyReported string `json:"proxy_reported,omitempty"`
	Summary       string `json:"summary"`
	// Plan 74 step f: the effective identity of the caller for the backend: off, "on (active)" or "on (waits:
	// <reason>)"; empty from a server node of an older release.
	IdentityState string `json:"identity_state,omitempty"`
	// Plan 77 §4.3: the mode (certificate, table or strict), the reason of the mode table (gate, warm-up or
	// capability) and the end of the warm-up.
	IdentityMode       string `json:"identity_mode,omitempty"`
	IdentityModeReason string `json:"identity_mode_reason,omitempty"`
	IdentityCertFrom   string `json:"identity_cert_from,omitempty"`
}

// ServiceListInput is the input of list_services.
type ServiceListInput struct {
	Removed bool `json:"removed,omitempty" jsonschema:"also the removed services"`
}

func (t *tools) listServices(ctx context.Context, in ServiceListInput) (ServiceList, error) {
	v, err := t.b.DeviceServices(ctx, in.Removed)
	if err != nil {
		return ServiceList{}, err
	}
	out := ServiceList{Gate: v.GetMode(), Offers: []ServiceOffer{}, Services: []Service{}}
	for _, o := range v.GetOffers() {
		x := ServiceOffer{Target: o.GetTargetKind() + " " + o.GetTargetName(), Groups: o.GetGroups(), Own: o.GetOwn(),
			Max: o.GetMax(), Approval: o.GetApproval(), ZoneNames: o.GetZoneNames(), Identity: o.GetIdentity(),
			IdentityStrict: o.GetIdentityStrict()}
		if o.GetLifetimeMs() > 0 {
			x.Lifetime = (time.Duration(o.GetLifetimeMs()) * time.Millisecond).String()
		}
		out.Offers = append(out.Offers, x)
	}
	for _, s := range v.GetServices() {
		x := Service{ID: s.GetId(), Name: s.GetName(), Source: s.GetSource(), State: s.GetState(),
			Summary: admin.ServiceState(s), Ports: s.GetPorts(), Groups: s.GetGroups(), ZoneNames: s.GetZoneNames(),
			Created: ms(s.GetCreatedMs()), End: ms(s.GetEndMs()), Identities: []ServiceIdentity{}, Own: s.GetOwn(),
			LifetimeMs: s.GetLifetimeMs(), Identity: s.GetIdentity(), IdentityStrict: s.GetIdentityStrict()}
		for _, i := range s.GetIdentities() {
			x.Identities = append(x.Identities, ServiceIdentity{Name: i.GetName(), Host: i.GetHostName(),
				HostState: i.GetHostState(), Address4: i.GetIp4(), Address6: i.GetIp6(), Key: i.GetKey(),
				Capable: i.GetCapable(), Runs: i.GetRuns(), SigningKey: i.GetSigningKey(), ProxyState: i.GetProxyState(),
				ProxyReason: i.GetProxyReason(), ProxyReported: ms(i.GetProxyReportedMs()), Summary: admin.IdentityState(i),
				IdentityState: admin.IdentityText(admin.IdentityKindService, admin.IdentityStatus{
					State: i.GetIdentityState(), Waits: i.GetIdentityWaits()}),
				IdentityMode: i.GetIdentityMode(), IdentityModeReason: i.GetIdentityModeReason(),
				IdentityCertFrom: ms(i.GetIdentityCertFromMs())})
		}
		out.Services = append(out.Services, x)
	}
	return out, nil
}

// lookup gets the lists that the operations of the services need.
func (t *tools) serviceLookup(ctx context.Context) (admin.ServiceLookup, error) {
	l := admin.ServiceLookup{NewID: t.b.NewID}
	var err error
	if l.Hosts, err = t.b.Hosts(ctx); err != nil {
		return l, err
	}
	if l.Groups, err = t.b.Groups(ctx); err != nil {
		return l, err
	}
	l.Profiles, err = t.b.Profiles(ctx)
	return l, err
}

// ServiceGateInput is the input of propose_service_gate.
type ServiceGateInput struct {
	Mode string `json:"mode" jsonschema:"off, profiles or all" enum:"off,profiles,all"`
}

func (t *tools) proposeServiceGate(_ context.Context, in ServiceGateInput) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetDeviceServices{Mode: in.Mode})}, nil
}

// ServicePutInput is the input of propose_service_put.
type ServicePutInput struct {
	Name      string   `json:"name" jsonschema:"the name of the service: a DNS label"`
	Hosts     []string `json:"hosts" jsonschema:"the devices of profiles that run the service"`
	Ports     []uint32 `json:"ports" jsonschema:"the TCP ports"`
	Groups    []string `json:"groups,omitempty" jsonschema:"the destination-only groups of the service"`
	ZoneNames []string `json:"zone_names,omitempty" jsonschema:"the names directly in the zone"`
}

func (t *tools) proposeServicePut(ctx context.Context, in ServicePutInput) ([]*raftv1.Operation, error) {
	v, err := t.b.DeviceServices(ctx, false)
	if err != nil {
		return nil, err
	}
	l, err := t.serviceLookup(ctx)
	if err != nil {
		return nil, err
	}
	op, err := admin.PutServiceOp(v, l, admin.ServiceSpec{Name: in.Name, Hosts: in.Hosts, Ports: in.Ports,
		Groups: in.Groups, ZoneNames: in.ZoneNames})
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

// ServiceRefInput is the input of propose_service_remove and propose_service_approve.
type ServiceRefInput struct {
	Service string `json:"service" jsonschema:"the name of the service, <service>.<host>, or its ID"`
}

func (t *tools) serviceByRef(ctx context.Context, ref string) (*apiv1.DeviceServiceInfo, error) {
	v, err := t.b.DeviceServices(ctx, false)
	if err != nil {
		return nil, err
	}
	return admin.ServiceByRef(v, ref)
}

func (t *tools) proposeServiceRemove(ctx context.Context, in ServiceRefInput) ([]*raftv1.Operation, error) {
	s, err := t.serviceByRef(ctx, in.Service)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.RemoveService{Id: s.GetId()})}, nil
}

func (t *tools) proposeServiceApprove(ctx context.Context, in ServiceRefInput) ([]*raftv1.Operation, error) {
	s, err := t.serviceByRef(ctx, in.Service)
	if err != nil {
		return nil, err
	}
	op, err := admin.ApproveServiceOp(s)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

// ServiceOfferInput is the input of propose_service_offer.
type ServiceOfferInput struct {
	Profile       string   `json:"profile,omitempty" jsonschema:"the profile of the offer (or group)"`
	Group         string   `json:"group,omitempty" jsonschema:"the group of the offer (or profile)"`
	Groups        []string `json:"groups,omitempty" jsonschema:"the destination-only groups that a service can have (a change: without this field the current groups; [] for none)"`
	Own           *bool    `json:"own,omitempty" jsonschema:"the audience: the other devices of the same user (only a group)"`
	Max           *uint32  `json:"max,omitempty" jsonschema:"the most services of one device, 1 to 100 (a new offer: 5 for a profile, 3 for a group)"`
	LifetimeHours *uint32  `json:"lifetime_hours,omitempty" jsonschema:"the longest time until the end of a service in hours; 0: no end (only a profile; a new offer of a group: 8)"`
	Approval      string   `json:"approval,omitempty" jsonschema:"admin (the default of a new offer): a new service waits for an approver; none: active at once" enum:"admin,none"`
	ZoneNames     []string `json:"zone_names,omitempty" jsonschema:"names and patterns (web*) directly in the zone (only a profile; a change: without this field the current names; [] for none)"`
	Clear         bool     `json:"clear,omitempty" jsonschema:"remove the offer"`
}

func (t *tools) proposeServiceOffer(ctx context.Context, in ServiceOfferInput) ([]*raftv1.Operation, error) {
	if (in.Profile == "") == (in.Group == "") {
		return nil, errors.New("exactly one of profile and group")
	}
	l, err := t.serviceLookup(ctx)
	if err != nil {
		return nil, err
	}
	v, err := t.b.DeviceServices(ctx, false)
	if err != nil {
		return nil, err
	}
	l.Offers = v.GetOffers()
	// S-454: a change of an offer keeps the current values of the fields that the input does not have.
	spec := admin.ServiceOfferSpec{Profile: in.Profile, Group: in.Group, Groups: in.Groups, Approval: in.Approval,
		ZoneNames: in.ZoneNames, Clear: in.Clear, Given: map[string]bool{admin.OfferGroups: in.Groups != nil,
			admin.OfferOwn: in.Own != nil, admin.OfferMax: in.Max != nil, admin.OfferLifetime: in.LifetimeHours != nil,
			admin.OfferApproval: in.Approval != "", admin.OfferZone: in.ZoneNames != nil}}
	if in.Own != nil {
		spec.Own = *in.Own
	}
	if in.Max != nil {
		spec.Max = *in.Max
	}
	if in.LifetimeHours != nil {
		spec.Lifetime = time.Duration(*in.LifetimeHours) * time.Hour
	}
	op, err := admin.ServiceOfferOp(l, spec)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

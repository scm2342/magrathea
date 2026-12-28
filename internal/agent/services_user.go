package agent

// The services of a device of a user (plan 61 §8, §9, use 3): the agent keeps the last request of each service (for a
// start), the pre-approval of the user, and stops the services at a disconnect and at "Forget network".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/generation"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	// servicesPublishedFile is the last request of each service of this device (the agent keeps it for a start).
	servicesPublishedFile = "services-published.json"
	// servicesAllowFile is the pre-approval of the user (plan 61 §8).
	servicesAllowFile = "services-allow.json"
	// maxAllowFor is the longest time of a pre-approval (plan 61 §8).
	maxAllowFor = 30 * 24 * time.Hour
	// minServiceLifetime is the shortest lifetime of a service (the state refuses less).
	minServiceLifetime = 5 * time.Minute
	maxAllowRanges     = 16
)

// publishedServices reads the last requests of the services of this device (name -> request).
func (a *Agent) publishedServices() (map[string]*localv1.PublishedService, error) {
	out := map[string]*localv1.PublishedService{}
	b, err := os.ReadFile(a.path(servicesPublishedFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("agent: %s: %w", servicesPublishedFile, err)
	}
	for name, r := range raw {
		p := &localv1.PublishedService{}
		if err := protojson.Unmarshal(r, p); err != nil {
			return nil, fmt.Errorf("agent: %s: %w", servicesPublishedFile, err)
		}
		out[name] = p
	}
	return out, nil
}

// updatePublished changes the record of a service; nil from f removes it.
func (a *Agent) updatePublished(name string, f func(*localv1.PublishedService) *localv1.PublishedService) error {
	a.backendsMu.Lock()
	defer a.backendsMu.Unlock()
	all, err := a.publishedServices()
	if err != nil {
		return err
	}
	if p := f(all[name]); p == nil {
		delete(all, name)
	} else {
		p.Name = name
		all[name] = p
	}
	raw := map[string]json.RawMessage{}
	for n, p := range all {
		b, err := protojson.Marshal(p)
		if err != nil {
			return err
		}
		raw[n] = b
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(a.path(servicesPublishedFile), b, 0o600)
}

// serviceAllow reads the pre-approval (nil: none).
func (a *Agent) serviceAllow() (*localv1.ServiceAllow, error) {
	b, err := os.ReadFile(a.path(servicesAllowFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	al := &localv1.ServiceAllow{}
	if err := protojson.Unmarshal(b, al); err != nil {
		return nil, fmt.Errorf("agent: %s: %w", servicesAllowFile, err)
	}
	return al, nil
}

// checkAllow checks a new pre-approval: 1 to 16 port ranges that do not cover all ports, own or a group, and an end
// in the next 30 days.
func checkAllow(al *localv1.ServiceAllow, now time.Time) error {
	rs := al.GetPorts()
	if len(rs) == 0 || len(rs) > maxAllowRanges {
		return fmt.Errorf("1 to %d port ranges", maxAllowRanges)
	}
	covered := map[uint32]bool{}
	for _, r := range rs {
		if r.GetFrom() < 1 || r.GetTo() > 65535 || r.GetFrom() > r.GetTo() {
			return fmt.Errorf("the port range %d-%d", r.GetFrom(), r.GetTo())
		}
		for p := r.GetFrom(); p <= r.GetTo(); p++ {
			covered[p] = true
		}
	}
	if len(covered) == 65535 {
		return errors.New("a pre-approval never has all ports")
	}
	if !al.GetOwn() && len(al.GetGroups()) == 0 {
		return errors.New("a pre-approval needs the audience own or a group")
	}
	for _, g := range al.GetGroups() {
		if g == "" || strings.ContainsAny(g, " ,\n") {
			return fmt.Errorf("the group %q", g)
		}
	}
	until := time.UnixMilli(al.GetUntilMs())
	if !until.After(now.Add(minServiceLifetime)) || until.After(now.Add(maxAllowFor)) {
		return fmt.Errorf("the end of a pre-approval is %v to %v from now", minServiceLifetime, maxAllowFor)
	}
	return nil
}

// insideAllow reports whether a request is inside the pre-approval: each port in a range, own and the groups in it,
// and an end before its end. It returns the lifetime to request: the requested one, or the rest of the pre-approval
// (the state then takes the shorter one of it and the offer).
func insideAllow(al *localv1.ServiceAllow, ports []uint32, groups []string, own bool, life int64,
	now time.Time) (int64, bool) {
	if al == nil {
		return life, false
	}
	rest := al.GetUntilMs() - now.UnixMilli()
	if rest < minServiceLifetime.Milliseconds() || own && !al.GetOwn() {
		return life, false
	}
	for _, g := range groups {
		if !slices.Contains(al.GetGroups(), g) {
			return life, false
		}
	}
	for _, p := range ports {
		if !slices.ContainsFunc(al.GetPorts(), func(r *localv1.PortRange) bool { return p >= r.GetFrom() && p <= r.GetTo() }) {
			return life, false
		}
	}
	switch {
	case life == 0:
		return rest, true
	case life > rest:
		return life, false
	}
	return life, true
}

// backendsInside reports whether the local backends of a publish stay inside the pre-approval (S-433, SR-2026-12-19):
// the ranges are local ports, so the port of each given backend is in a range, and a port with a backend keeps it.
func backendsInside(al *localv1.ServiceAllow, given, old map[uint32]string) bool {
	for p, be := range given {
		if cur, ok := old[p]; ok && cur != be {
			return false
		}
		if devservice.GetsIdentity(be) { // plan 64 §4, plan 71 §5: always the action service
			return false
		}
		_, port, err := net.SplitHostPort(be)
		n, perr := strconv.ParseUint(port, 10, 16)
		if err != nil || perr != nil || !slices.ContainsFunc(al.GetPorts(), func(r *localv1.PortRange) bool {
			return uint32(n) >= r.GetFrom() && uint32(n) <= r.GetTo()
		}) {
			return false
		}
	}
	return true
}

// publishConsent is the consent of a publish or a start (plan 61 §8, R-05): inside the pre-approval the action use of
// the call is enough; else the action service (the own password). Another user than the one who joined the device
// needs service-other.
func (a *Agent) publishConsent(ctx context.Context, interactive, inside bool) error {
	if !inside && !granted(ctx, actionService) {
		if err := a.authorizeCall(ctx, actionService, interactive); err != nil {
			return err
		}
	}
	return a.otherRight(ctx, actionServiceOther, interactive)
}

// StopService stops a service of this device (plan 61 §9) with a signed request. The safe direction: the call needs
// only the action use.
func (l *localService) StopService(ctx context.Context,
	req *connect.Request[localv1.StopServiceRequest]) (*connect.Response[localv1.StopServiceResponse], error) {
	a := l.a
	name := req.Msg.GetName()
	if _, err := a.sendServiceRequest(ctx, &signv1.DeviceServiceRequest{Name: name, Stop: true}); err != nil {
		return nil, err
	}
	if err := a.updatePublished(name, func(p *localv1.PublishedService) *localv1.PublishedService {
		if p != nil {
			p.State, p.EndMs = "stopped", 0
		}
		return p
	}); err != nil {
		return nil, err
	}
	p, _ := peer(ctx)
	a.log.Info("a service stopped through the agent socket", "caller", p, "service", name)
	return connect.NewResponse(&localv1.StopServiceResponse{}), nil
}

// StartService starts a stopped service of this device again with its last request and a new end (plan 61 §9).
func (l *localService) StartService(ctx context.Context,
	req *connect.Request[localv1.StartServiceRequest]) (*connect.Response[localv1.StartServiceResponse], error) {
	a := l.a
	all, err := a.publishedServices()
	if err != nil {
		return nil, err
	}
	rec := all[req.Msg.GetName()]
	if rec == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("this device did not publish a service %s "+
			"(publish it with its ports and its audience)", req.Msg.GetName()))
	}
	life := rec.GetLifetimeMs()
	if req.Msg.GetLifetimeMs() != 0 {
		life = req.Msg.GetLifetimeMs()
	}
	resp, err := a.publishService(ctx, req.Header().Get(InteractiveHeader) == "1", &signv1.DeviceServiceRequest{
		Name: rec.GetName(), Ports: rec.GetPorts(), Groups: rec.GetGroups(), ZoneNames: rec.GetZoneNames(),
		Own: rec.GetOwn(), LifetimeMs: life}, nil)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.StartServiceResponse{ServiceId: resp.GetServiceId(), State: resp.GetState(),
		EndMs: resp.GetEndMs()}), nil
}

// publishService checks the consent, sends the request r and records it. The lifetime inside the pre-approval ends
// with it.
func (a *Agent) publishService(ctx context.Context, interactive bool, r *signv1.DeviceServiceRequest,
	backends map[uint32]string) (*localv1.PublishServiceResponse, error) {
	al, err := a.serviceAllow()
	if err != nil {
		return nil, err
	}
	life, inside := insideAllow(al, r.GetPorts(), r.GetGroups(), r.GetOwn(), r.GetLifetimeMs(), a.opt.Now())
	if inside && len(backends) > 0 {
		old, err := devservice.ReadBackends(filepath.Join(a.opt.Dir, devservice.BackendsFile))
		if err != nil {
			return nil, err
		}
		inside = backendsInside(al, backends, old[r.GetName()])
	}
	if err := a.publishConsent(ctx, interactive, inside); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	r.LifetimeMs = life
	rec := &localv1.PublishedService{Ports: r.GetPorts(), Groups: r.GetGroups(), ZoneNames: r.GetZoneNames(),
		Own: r.GetOwn(), LifetimeMs: life}
	resp, err := a.sendServiceRequest(ctx, r)
	if err != nil {
		return nil, err
	}
	rec.State, rec.EndMs = resp.GetState(), resp.GetEndMs()
	if err := a.updatePublished(r.GetName(), func(*localv1.PublishedService) *localv1.PublishedService {
		return rec
	}); err != nil {
		return nil, err
	}
	p, _ := peer(ctx)
	a.log.Info("a service published through the agent socket", "caller", p, "service", r.GetName(),
		"ports", rec.GetPorts(), "groups", rec.GetGroups(), "zone_names", rec.GetZoneNames(), "own", rec.GetOwn(),
		"lifetime_ms", life, "pre_approval", inside, "state", resp.GetState())
	return &localv1.PublishServiceResponse{ServiceId: resp.GetServiceId(), State: resp.GetState(),
		EndMs: resp.GetEndMs()}, nil
}

// SetServiceAllow sets or removes the pre-approval (plan 61 §8): the call needs the action service (the own
// password), and another user needs service-other.
func (l *localService) SetServiceAllow(ctx context.Context,
	req *connect.Request[localv1.SetServiceAllowRequest]) (*connect.Response[localv1.SetServiceAllowResponse], error) {
	a := l.a
	if err := a.otherRight(ctx, actionServiceOther, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	p, _ := peer(ctx)
	if req.Msg.GetClear() {
		if err := os.Remove(a.path(servicesAllowFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		a.log.Info("the pre-approval of the services removed", "caller", p)
		return connect.NewResponse(&localv1.SetServiceAllowResponse{}), nil
	}
	al := req.Msg.GetAllow()
	if err := checkAllow(al, a.opt.Now()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("agent: %w", err))
	}
	b, err := protojson.Marshal(al)
	if err != nil {
		return nil, err
	}
	if err := generation.WriteFileAtomic(a.path(servicesAllowFile), b, 0o600); err != nil {
		return nil, err
	}
	a.log.Info("the pre-approval of the services set", "caller", p, "ports", al.GetPorts(), "own", al.GetOwn(),
		"groups", al.GetGroups(), "until_ms", al.GetUntilMs())
	return connect.NewResponse(&localv1.SetServiceAllowResponse{}), nil
}

// stopPublished stops the active services that this device published (a disconnect, "Forget network", the tray;
// plan 61 §9), best effort: the supervisor stops the proxies of a disconnected device anyway, and a revocation ends
// them. It returns the names of the stopped services and of the services that did not stop.
func (a *Agent) stopPublished(ctx context.Context) (stopped, failed []string) {
	all, err := a.publishedServices()
	if err != nil || len(all) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	now := a.opt.Now().UnixMilli()
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if p := all[name]; p.GetState() != "active" || p.GetEndMs() != 0 && p.GetEndMs() <= now {
			continue // stopped, pending, or at its end (the proxy stopped itself)
		}
		if _, err := a.sendServiceRequest(ctx, &signv1.DeviceServiceRequest{Name: name, Stop: true}); err != nil {
			a.log.Warn("the stop of a service", "service", name, "error", err)
			failed = append(failed, name)
			continue
		}
		_ = a.updatePublished(name, func(p *localv1.PublishedService) *localv1.PublishedService {
			if p != nil {
				p.State, p.EndMs = "stopped", 0
			}
			return p
		})
		a.log.Info("a service stopped with the device", "service", name)
		stopped = append(stopped, name)
	}
	return stopped, failed
}

// StopAllServices stops each active service that this device published (the tray: "Stop all services"). The safe
// direction: the call needs only the action use.
func (l *localService) StopAllServices(ctx context.Context,
	_ *connect.Request[localv1.StopAllServicesRequest]) (*connect.Response[localv1.StopAllServicesResponse], error) {
	p, _ := peer(ctx)
	stopped, failed := l.a.stopPublished(ctx)
	l.a.log.Info("all services stopped through the agent socket", "caller", p, "stopped", stopped, "failed", failed)
	return connect.NewResponse(&localv1.StopAllServicesResponse{Stopped: stopped, Failed: failed}), nil
}

// serviceCounts are the services of this device in the overlay (an end in the future or none) and the active services
// that it published, for the status (plan 61 §8: "this device offers N services").
func (a *Agent) serviceCounts(now time.Time) (offered, published uint32) {
	offered = devservice.OfferedServices(a.currentBundle(), now)
	all, _ := a.publishedServices()
	for _, p := range all {
		if p.GetState() == "active" && (p.GetEndMs() == 0 || p.GetEndMs() > now.UnixMilli()) {
			published++
		}
	}
	return offered, published
}

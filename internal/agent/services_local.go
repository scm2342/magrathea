package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/sign"
)

// ListServices returns the services of this device with their local backends and their state (plan 61 §8).
func (l *localService) ListServices(context.Context,
	*connect.Request[localv1.ListServicesRequest]) (*connect.Response[localv1.ListServicesResponse], error) {
	a := l.a
	out := &localv1.ListServicesResponse{IdentityChain: a.identityChainPath()}
	a.mu.RLock()
	if a.state != nil {
		out.NetworkFingerprint = a.state.Fingerprint
	}
	a.mu.RUnlock()
	al, err := a.serviceAllow()
	if err != nil {
		return nil, err
	}
	out.Allow = al
	pub, err := a.publishedServices()
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(pub)) {
		out.Published = append(out.Published, pub[name])
	}
	b := a.currentBundle()
	if b == nil || len(b.GetServices()) == 0 {
		return connect.NewResponse(out), nil
	}
	backends, err := devservice.ReadBackends(filepath.Join(a.opt.Dir, devservice.BackendsFile))
	if err != nil {
		return nil, err
	}
	k, keysErr := a.serviceKeys()
	for _, s := range b.GetServices() {
		ls := &localv1.LocalService{IdentityId: s.GetIdentityId(), Name: s.GetName(), CertName: s.GetCertName(),
			EndMs: s.GetEndMs(), Ip4: s.GetIp4(), Ip6: s.GetIp6(), State: devservice.StateKey,
			SignedService: devservice.SignedName(s), IdentityName: devservice.IdentityName(s)}
		if keysErr == nil {
			ls.State = devservice.State(s, k, a.serviceCert(s.GetIdentityId()))
		}
		for _, p := range s.GetPorts() {
			be, set := backends.Backend(s.GetName(), p)
			lp := &localv1.LocalServicePort{Port: p, Backend: be, NoBackend: !set}
			if u, err := devservice.ParseUnixBackend(be); err == nil { // plan 64 §4: the form of the host
				lp.Backend, lp.Unix, lp.OwnerUid = devservice.UnixPrefix+u.Path, true, u.Owner
			}
			if devservice.IsSigned(be) {
				lp.Signed = true
				lp.SignedState = devservice.SignedPortState(s, keysErr == nil && len(a.serviceStatement(k, s)) > 0)
			}
			ls.Ports = append(ls.Ports, lp)
		}
		out.Services = append(out.Services, ls)
	}
	slices.SortFunc(out.Services, func(x, y *localv1.LocalService) int { return strings.Compare(x.GetName(), y.GetName()) })
	return connect.NewResponse(out), nil
}

// SetServiceBackend sets or clears the local backend of a port of a service of this device (plan 61 §8): only an
// address in 127.0.0.0/8 or ::1. The user who joined the host, root and the user of the agent (the call needed the
// action service: the own password); another user, also a member of the socket group, needs service-other (the
// password of an admin). A new generation gives the backend to the proxy.
func (l *localService) SetServiceBackend(ctx context.Context,
	req *connect.Request[localv1.SetServiceBackendRequest]) (*connect.Response[localv1.SetServiceBackendResponse], error) {
	a := l.a
	if err := a.otherRight(ctx, actionServiceOther, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	m := req.Msg
	backend, err := a.hostBackend(ctx, m.GetBackend())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	b := a.currentBundle()
	var found bool
	for _, s := range b.GetServices() {
		if s.GetName() == m.GetName() {
			if !slices.Contains(s.GetPorts(), m.GetPort()) {
				return nil, connect.NewError(connect.CodeInvalidArgument,
					fmt.Errorf("the service %s has no port %d", m.GetName(), m.GetPort()))
			}
			found = true
		}
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("this device has no service "+m.GetName()))
	}
	if err := a.updateBackends(m.GetName(), func(ports map[uint32]string) map[uint32]string {
		if backend == "" {
			delete(ports, m.GetPort())
		} else {
			ports[m.GetPort()] = backend
		}
		return ports
	}); err != nil {
		return nil, err
	}
	p, _ := peer(ctx)
	a.log.Info("the backend of a service through the agent socket", "caller", p, "service", m.GetName(),
		"port", m.GetPort(), "backend", backend)
	if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.SetServiceBackendResponse{}), nil
}

// hostBackend checks a backend that the host gives (empty: none) and returns its stored form. A backend on a unix
// socket (plan 64 §4) is unix:<path>: the agent checks the path (CheckUnixDirs) and records the owner of the socket:
// the user who joined the host when a user other than root joined it through the socket (also on a device of a
// profile, and also when root calls: S-478), else the caller (root or a member of the socket group). The call needed the action service; a pre-approval is not enough (backendsInside).
func (a *Agent) hostBackend(ctx context.Context, backend string) (string, error) {
	if backend == "" {
		return "", nil
	}
	if !devservice.IsUnix(backend) {
		return backend, devservice.CheckBackend(backend)
	}
	if !devfeature.UnixBackends() {
		return "", errors.New("a backend on a unix socket is not possible on this host (its architecture or system)")
	}
	path, ok := devservice.HostUnixPath(backend)
	if !ok {
		return "", fmt.Errorf("backend %q: a unix socket is unix:<absolute path>", backend)
	}
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return "", errors.New("agent: unknown caller")
	}
	owner := c.uid
	a.mu.RLock()
	if a.state != nil {
		if uid, err := strconv.ParseUint(a.state.JoinedBy, 10, 32); err == nil && uid != 0 {
			owner = uint32(uid)
		}
	}
	a.mu.RUnlock()
	check := a.unixCheck
	if check == nil {
		check = devservice.CheckUnixDirs
	}
	if err := devservice.CheckUnixPath(path); err != nil {
		return "", err
	}
	if err := check(path, owner); err != nil {
		return "", err
	}
	return devservice.UnixBackend{Path: path, Owner: owner}.String(), nil
}

// updateBackends changes the local backends of the service name in the file of the backends; nil from f removes them.
func (a *Agent) updateBackends(name string, f func(map[uint32]string) map[uint32]string) error {
	a.backendsMu.Lock()
	defer a.backendsMu.Unlock()
	path := filepath.Join(a.opt.Dir, devservice.BackendsFile)
	backends, err := devservice.ReadBackends(path)
	if err != nil {
		return err
	}
	ports := backends[name]
	if ports == nil {
		ports = map[uint32]string{}
	}
	if ports = f(ports); len(ports) == 0 {
		delete(backends, name)
	} else {
		backends[name] = ports
	}
	return devservice.WriteBackends(path, backends)
}

// PublishService publishes or changes a service of this device (plan 61 §4.3, §8): the agent signs the request with
// the device key (purpose service-request; only this code signs it) and sends it to a server node, which checks it
// against the offer of the profile. After the request was applied, the given backends go into the file of the
// backends; a port that stays keeps its backend, the backends of the other ports go. The consent: publishService.
func (l *localService) PublishService(ctx context.Context,
	req *connect.Request[localv1.PublishServiceRequest]) (*connect.Response[localv1.PublishServiceResponse], error) {
	a := l.a
	m := req.Msg
	interactive := req.Header().Get(InteractiveHeader) == "1"
	// S-479 (SR-2026-12-22): a backend that gets the identity of the caller (a unix socket, or signed, plan 71 §5)
	// always needs the action service (no pre-approval covers it). Ask for it before hostBackend looks at the path: a
	// caller with only the action use learns nothing about a path.
	if slices.ContainsFunc(slices.Collect(maps.Values(m.GetBackends())), devservice.GetsIdentity) &&
		!granted(ctx, actionService) {
		if err := a.authorizeCall(ctx, actionService, interactive); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		ctx = context.WithValue(ctx, grantedKey{}, actionService)
	}
	ports := slices.Sorted(slices.Values(m.GetPorts()))
	ports = slices.Compact(ports)
	stored := map[uint32]string{}
	for p, be := range m.GetBackends() {
		if !slices.Contains(ports, p) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("a backend for port %d, which is not "+
				"a port of the service", p))
		}
		s, err := a.hostBackend(ctx, be)
		if err != nil || s == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, cmp.Or(err, fmt.Errorf("port %d: no backend", p)))
		}
		stored[p] = s
	}
	groups := slices.Compact(slices.Sorted(slices.Values(m.GetGroups())))
	zone := slices.Compact(slices.Sorted(slices.Values(m.GetZoneNames())))
	resp, err := a.publishService(ctx, interactive, &signv1.DeviceServiceRequest{
		Name: m.GetName(), Ports: ports, Groups: groups, ZoneNames: zone, Own: m.GetOwn(),
		LifetimeMs: m.GetLifetimeMs()}, stored)
	if err != nil {
		return nil, err
	}
	if err := a.updateBackends(m.GetName(), func(old map[uint32]string) map[uint32]string {
		maps.DeleteFunc(old, func(p uint32, _ string) bool { return !slices.Contains(ports, p) })
		maps.Copy(old, stored)
		// S-432: the host publishes the service itself, so a new port without a given backend goes to the same port
		// on 127.0.0.1 (written here: the proxy opens only a port with a local backend).
		for _, p := range ports {
			if _, ok := old[p]; !ok {
				old[p] = devservice.DefaultBackend(p)
			}
		}
		return old
	}); err != nil {
		return nil, err
	}
	// S-445 (SR-2026-12-19): a new bundle can come between the request and the backends; a new generation gives the
	// proxy the backends at once.
	if b := a.currentBundle(); b != nil {
		if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

// RemoveService removes a service of this device (plan 61 §4.3, §8) with a signed request, and its local backends.
func (l *localService) RemoveService(ctx context.Context,
	req *connect.Request[localv1.RemoveServiceRequest]) (*connect.Response[localv1.RemoveServiceResponse], error) {
	a := l.a
	if err := a.otherRight(ctx, actionServiceOther, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	name := req.Msg.GetName()
	if _, err := a.sendServiceRequest(ctx, &signv1.DeviceServiceRequest{Name: name, Remove: true}); err != nil {
		return nil, err
	}
	if err := a.updateBackends(name, func(map[uint32]string) map[uint32]string { return nil }); err != nil {
		return nil, err
	}
	if err := a.updatePublished(name, func(*localv1.PublishedService) *localv1.PublishedService { return nil }); err != nil {
		return nil, err
	}
	p, _ := peer(ctx)
	a.log.Info("a service removed through the agent socket", "caller", p, "service", name)
	return connect.NewResponse(&localv1.RemoveServiceResponse{}), nil
}

// sendServiceRequest signs r with the device key and sends it to a server node. The time of each request is later
// than the time of the last one (the state refuses an older or equal time: the replay).
func (a *Agent) sendServiceRequest(ctx context.Context, r *signv1.DeviceServiceRequest) (*apiv1.RequestServiceResponse,
	error) {
	a.serviceReqMu.Lock()
	defer a.serviceReqMu.Unlock()
	a.mu.RLock()
	if a.chain != nil {
		r.NetworkId = a.chain.Current().GetNetworkId()
	}
	r.DeviceId = a.state.DeviceID
	a.mu.RUnlock()
	if r.DeviceId == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device is not joined"))
	}
	r.Version = 1
	r.TimeMs = max(a.opt.Now().UnixMilli(), a.serviceReqMs+1)
	signed, err := sign.SignMessage(sign.PurposeServiceRequest, r, a.signer())
	if err != nil {
		return nil, err
	}
	a.serviceReqMs = r.TimeMs
	send := a.requestService
	if send == nil {
		send = func(ctx context.Context, signed *signv1.Signed) (*apiv1.RequestServiceResponse, error) {
			var out *apiv1.RequestServiceResponse
			err := a.newClient().agentCall(ctx, func(ctx context.Context, c apiv1connect.AgentServiceClient) error {
				resp, err := c.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: signed}))
				if err == nil {
					out = resp.Msg
				}
				return err
			})
			return out, err
		}
	}
	return send(ctx, signed)
}

// otherRight checks that the caller is the user who joined the host, root or the user of the agent; another user
// needs the action other (the password of an admin).
func (a *Agent) otherRight(ctx context.Context, other string, interactive bool) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if a.privileged(c.localUser) || a.joinedBy(c.localUser) {
		return nil
	}
	return a.authorizeCall(ctx, other, interactive)
}

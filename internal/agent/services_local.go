package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devservice"
)

// ListServices returns the services of this device with their local backends and their state (plan 61 §8).
func (l *localService) ListServices(context.Context,
	*connect.Request[localv1.ListServicesRequest]) (*connect.Response[localv1.ListServicesResponse], error) {
	a := l.a
	out := &localv1.ListServicesResponse{}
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
			EndMs: s.GetEndMs(), Ip4: s.GetIp4(), Ip6: s.GetIp6(), State: devservice.StateKey}
		if keysErr == nil {
			ls.State = devservice.State(s, k, a.serviceCert(s.GetIdentityId()))
		}
		for _, p := range s.GetPorts() {
			_, set := backends[s.GetName()][p]
			ls.Ports = append(ls.Ports, &localv1.LocalServicePort{Port: p, Backend: backends.Backend(s.GetName(), p),
				DefaultBackend: !set})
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
	if m.GetBackend() != "" {
		if err := devservice.CheckBackend(m.GetBackend()); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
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
	a.backendsMu.Lock()
	path := filepath.Join(a.opt.Dir, devservice.BackendsFile)
	backends, err := devservice.ReadBackends(path)
	if err == nil {
		if m.GetBackend() == "" {
			delete(backends[m.GetName()], m.GetPort())
		} else {
			if backends[m.GetName()] == nil {
				backends[m.GetName()] = map[uint32]string{}
			}
			backends[m.GetName()][m.GetPort()] = m.GetBackend()
		}
		err = devservice.WriteBackends(path, backends)
	}
	a.backendsMu.Unlock()
	if err != nil {
		return nil, err
	}
	p, _ := peer(ctx)
	a.log.Info("the backend of a service through the agent socket", "caller", p, "service", m.GetName(),
		"port", m.GetPort(), "backend", m.GetBackend())
	if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.SetServiceBackendResponse{}), nil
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
	return a.authorize(ctx, other, interactive)
}

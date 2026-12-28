package main

// magrathea services identity (plan 71 §6): the values that the verifier of a TCP backend with the signed identity needs.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devservice"
)

// identityPolicy are the values for the policy of the verifier of one service.
type identityPolicy struct {
	Network string         `json:"network"` // the fingerprint of the network (hex)
	Service string         `json:"service"` // the field service: <service>.<host>
	Chain   string         `json:"chain"`   // the file of the manifest chain (empty: the agent writes none)
	Ports   []identityPort `json:"ports"`
}

// identityPort is a port with a signed backend.
type identityPort struct {
	Port        uint32 `json:"port"`
	Destination string `json:"destination"` // the address that the proxy connects to
	State       string `json:"state"`
}

// policyOf returns the values for the service name from the answer of the agent.
func policyOf(m *localv1.ListServicesResponse, name string) (*identityPolicy, error) {
	for _, s := range m.GetServices() {
		if s.GetName() != name {
			continue
		}
		p := &identityPolicy{Network: m.GetNetworkFingerprint(), Service: s.GetSignedService(), Chain: m.GetIdentityChain()}
		for _, port := range s.GetPorts() {
			if port.GetSigned() {
				p.Ports = append(p.Ports, identityPort{port.GetPort(), devservice.Address(port.GetBackend()),
					port.GetSignedState()})
			}
		}
		switch {
		case len(p.Ports) == 0:
			return nil, fmt.Errorf("no port of the service %s has a backend with the signed identity (magrathea services "+
				"backend %s <port>=signed:127.0.0.1:<port>)", name, name)
		case p.Service == "":
			return nil, errors.New("a server node has an older release: the network has no signed identity for the " +
				"services of devices yet")
		}
		return p, nil
	}
	return nil, errors.New("this device has no service " + name)
}

// print writes the values as text, or into the JSON output.
func (p *identityPolicy) print(w io.Writer) {
	if j := jsonResult(w); j != nil {
		j.set("network", p.Network)
		j.set("service", p.Service)
		j.set("chain", p.Chain)
		j.set("ports", p.Ports)
		j.set("start", identityStart)
	}
	chain := p.Chain
	if chain == "" {
		chain = "none (the agent runs without -identity-dir)"
	}
	fmt.Fprintf(w, "network      %s\nservice      %s\nchain        %s\n", p.Network, p.Service, chain)
	for _, port := range p.Ports {
		fmt.Fprintf(w, "destination  %s (port %d of the service; identity: %s)\n", port.Destination, port.Port, port.State)
	}
	fmt.Fprintf(w, "start        %s\n", identityStart)
}

// identityStart says that the policy also needs the start: only the backend knows it (S-615).
const identityStart = "the backend sets it: the time after it opened its port"

func servicesIdentityMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		if fs.NArg() != 1 {
			fmt.Fprintln(x.stderr, "usage: magrathea services identity [-socket <agent socket>] <service>")
			return 2
		}
		ctx, cancel := deadline(30 * time.Second)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "identity")
		if !ok {
			return 1
		}
		resp, err := s.Local().ListServices(ctx, connect.NewRequest(&localv1.ListServicesRequest{}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services identity:", err)
			return exitCode(err)
		}
		p, err := policyOf(resp.Msg, fs.Arg(0))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services identity:", err)
			return exitCode(err)
		}
		p.print(x.stdout)
		return 0
	}
}

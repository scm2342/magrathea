package main

// magrathea services identity (plan 71 §6, plan 74 step d): the values that the reader of a backend with the identity
// needs: a verifier of the signed identity on a TCP port, or the reader of a unix socket.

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

// identityPort is a port with the identity: a signed backend or a unix socket (plan 74 step d).
type identityPort struct {
	Port        uint32 `json:"port"`
	Destination string `json:"destination"`      // the address that the proxy connects to, or unix:<path>
	State       string `json:"state,omitempty"`  // the state of the signed identity
	Sender      string `json:"sender,omitempty"` // unix: the user whose uid the reader requires
}

// senderUser is the user of the proxies of the services: the sender on a unix socket.
const senderUser = "magrathea-services"

// policyOf returns the values for the service name from the answer of the agent.
func policyOf(m *localv1.ListServicesResponse, name string) (*identityPolicy, error) {
	for _, s := range m.GetServices() {
		if s.GetName() != name {
			continue
		}
		service := s.GetIdentityName()
		if service == "" {
			service = s.GetSignedService()
		}
		p := &identityPolicy{Network: m.GetNetworkFingerprint(), Service: service, Chain: m.GetIdentityChain()}
		for _, port := range s.GetPorts() {
			switch {
			case port.GetSigned():
				p.Ports = append(p.Ports, identityPort{Port: port.GetPort(),
					Destination: devservice.Address(port.GetBackend()), State: port.GetSignedState()})
			case port.GetUnix():
				p.Ports = append(p.Ports, identityPort{Port: port.GetPort(), Destination: port.GetBackend(),
					Sender: senderUser})
			}
		}
		switch {
		case len(p.Ports) == 0:
			return nil, fmt.Errorf("no port of the service %s has a backend with the identity (magrathea services "+
				"backend %s <port>=unix:<path> or signed:127.0.0.1:<port>)", name, name)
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
	signedPorts := false
	for _, port := range p.Ports {
		signedPorts = signedPorts || port.Sender == ""
	}
	fmt.Fprintf(w, "network      %s\nservice      %s\n", p.Network, p.Service)
	if signedPorts {
		chain := p.Chain
		if chain == "" {
			chain = "none (the agent runs without -identity-dir)"
		}
		fmt.Fprintf(w, "chain        %s\n", chain)
	}
	for _, port := range p.Ports {
		if port.Sender != "" {
			fmt.Fprintf(w, "destination  %s (port %d of the service; the sender: the user %s)\n", port.Destination,
				port.Port, port.Sender)
			continue
		}
		fmt.Fprintf(w, "destination  %s (port %d of the service; identity: %s)\n", port.Destination, port.Port, port.State)
	}
	if signedPorts {
		fmt.Fprintf(w, "start        %s\n", identityStart)
	}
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

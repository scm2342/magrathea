package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// Run runs the proxy of one service: it reads the first Input from in, closes its file access with Landlock (only
// ReadDirs; with Landlock ABI 4, TCP connections only to the ports of the backends and to port 53), and starts Nebula
// in user space with a listener for each port. A later Input reloads Nebula; other ports end the process with
// ErrRestart. The end of in, or of ctx, stops the proxy.
func Run(ctx context.Context, in io.Reader, o Options) error {
	dec := json.NewDecoder(in)
	first, err := readInput(dec)
	if err != nil {
		return err
	}
	connect := []uint16{53}
	var unixPorts bool
	for _, p := range first.Ports {
		if err := devservice.CheckBackend(p.Backend); err != nil {
			return err
		}
		if devservice.IsUnix(p.Backend) {
			unixPorts = true
			continue
		}
		connect = append(connect, backendPort(p.Backend))
	}
	// Plan 64 §4: the socket pair to the supervisor, before the filters (the descriptor is inherited).
	backends := inheritedClient()
	if err := Restrict(ReadDirs, connect); err != nil {
		if !o.WithoutLandlock || !errors.Is(err, ErrNoLandlock) {
			return err
		}
		o.Log.Warn("the proxy runs without Landlock (-without-landlock)", "error", err)
	}
	// Plan 64 §4 (R-04): no new unix socket in the proxy; only its supervisor connects to a backend on a unix socket.
	if err := DenyUnixSockets(); err != nil {
		if unixPorts || !errors.Is(err, ErrNoSeccompArch) {
			return err
		}
		o.Log.Warn("the proxy runs without the seccomp filter (this architecture has no backend on a unix socket)",
			"error", err)
	}
	lighthouses := addrs(first.Lighthouses)
	ports := make([]overlayproxy.Port, len(first.Ports))
	for i, p := range first.Ports {
		ports[i] = overlayproxy.Port{Port: p.Port, Backend: p.Backend, Unix: devservice.IsUnix(p.Backend)}
	}
	var table atomic.Pointer[devservice.IdentityTable]
	table.Store(first.Identity)
	var neb atomic.Pointer[overlayproxy.Nebula]
	fwd := &overlayproxy.Forwarder{MaxConns: overlayproxy.DefaultMaxConns, Idle: overlayproxy.DefaultIdle, Log: o.Log,
		Unix: backends.Connect, Caller: func(remote netip.Addr) *serviceid.Identity {
			return caller(table.Load(), neb.Load(), remote)
		}}
	n, err := overlayproxy.Start(first.YAML, lighthouses, ports, fwd, o.Build, o.Log)
	if err != nil {
		return err
	}
	neb.Store(n)
	defer n.Close()
	o.Log.Info("the proxy of the service runs", "ports", n.Ports())
	done := make(chan error, 1)
	go func() {
		for {
			next, err := readInput(dec)
			if err != nil {
				done <- err
				return
			}
			if !slices.Equal(next.Ports, first.Ports) {
				done <- ErrRestart
				return
			}
			if err := n.Reload(next.YAML, addrs(next.Lighthouses)); err != nil {
				o.Log.Warn("reload the proxy", "error", err)
			}
			// Plan 64 §6 (R-10): the table with the firewall; a connection whose identity changed closes.
			table.Store(next.Identity)
			fwd.Recheck()
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		if errors.Is(err, io.EOF) {
			return nil // the supervisor stopped
		}
		return err
	}
}

// caller is the identity of a caller for a backend on a unix socket (plan 64 §6): the entry of the table, confirmed
// by the certificate of the tunnel; without a table, the kind unknown with an empty network (the header then fails:
// the connection ends).
func caller(t *devservice.IdentityTable, n *overlayproxy.Nebula, remote netip.Addr) *serviceid.Identity {
	if t == nil {
		return &serviceid.Identity{V: serviceid.Version, Kind: serviceid.KindUnknown}
	}
	var pc *devservice.PeerCert
	if c := n.PeerCert(remote); c != nil {
		pc = &devservice.PeerCert{Name: c.Name(), Key: c.PublicKey(), Groups: c.Groups()}
	}
	return t.Lookup(remote, pc)
}

func readInput(dec *json.Decoder) (*Input, error) {
	in := &Input{}
	if err := dec.Decode(in); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("the input of the supervisor: %w", err)
	}
	if in.YAML == "" || len(in.Ports) == 0 {
		return nil, errors.New("the input of the supervisor: no configuration or no port")
	}
	return in, nil
}

func addrs(l []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range l {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// backendPort is the port of a backend that CheckBackend accepted.
func backendPort(backend string) uint16 {
	ap, err := netip.ParseAddrPort(backend)
	if err != nil {
		return 0
	}
	return ap.Port()
}

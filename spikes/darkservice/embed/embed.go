// Package embed is the core of the spike dark-service (plan 73 §9 step a): upstream Nebula in user space in the process
// of an application, only a listener, each accepted connection as one end of an unnamed socket pair, and the identity of
// the caller from the certificate of the tunnel. Throwaway code: not part of Magrathea.
package embed

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/service"
)

// Instance is one Nebula host in the process.
type Instance struct {
	C       *config.C
	Control *nebula.Control
	Service *service.Service
}

// Start starts Nebula in user space with the YAML configuration (no TUN, no root).
func Start(yaml string, logOut io.Writer) (*Instance, error) {
	c := config.NewC(slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := c.LoadString(yaml); err != nil {
		return nil, err
	}
	l := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctrl, err := nebula.Main(c, false, "dark-service-spike", l, overlay.NewUserDeviceFromConfig)
	if err != nil {
		return nil, err
	}
	s, err := service.New(ctrl)
	if err != nil {
		return nil, err
	}
	return &Instance{C: c, Control: ctrl, Service: s}, nil
}

// Reload loads a new configuration (for example other firewall rules).
func (i *Instance) Reload(yaml string) error {
	r := i.C.ReloadConfigString(yaml)
	if r.Err != nil {
		return r.Err
	}
	return nil
}

// Close stops Nebula.
func (i *Instance) Close() { _ = i.Service.Close() }

// Identity is the identity of a caller from the certificate of its tunnel.
type Identity struct {
	Addr   string   `json:"addr"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// identity reads the certificate of the peer by its overlay address.
func (i *Instance) identity(remote net.Addr) (*Identity, error) {
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return nil, err
	}
	crt := i.Control.GetCertByVpnIp(ap.Addr())
	if crt == nil {
		return nil, fmt.Errorf("no certificate for %v", ap.Addr())
	}
	return &Identity{Addr: ap.Addr().String(), Name: crt.Name(), Groups: crt.Groups()}, nil
}

// Listener accepts the connections of one overlay port.
type Listener struct {
	i  *Instance
	ln net.Listener
}

// Listen listens on a TCP port of the overlay address.
func (i *Instance) Listen(port int) (*Listener, error) {
	ln, err := i.Service.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	return &Listener{i: i, ln: ln}, nil
}

// Accept waits for a connection. It returns the application end of a socket pair and the identity as JSON; the
// library copies between the other end and the overlay connection.
func (l *Listener) Accept() (fd int, identityJSON []byte, err error) {
	c, err := l.ln.Accept()
	if err != nil {
		return -1, nil, err
	}
	id, err := l.i.identity(c.RemoteAddr())
	if err != nil {
		c.Close()
		return -1, nil, err
	}
	b, _ := json.Marshal(id)
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		c.Close()
		return -1, nil, err
	}
	f := os.NewFile(uintptr(pair[1]), "overlay-conn")
	local, err := net.FileConn(f) // dups the descriptor
	f.Close()
	if err != nil {
		syscall.Close(pair[0])
		c.Close()
		return -1, nil, err
	}
	go bridge(c, local)
	return pair[0], b, nil
}

// AcceptConn waits for a connection and returns the overlay connection itself (for the comparison of the throughput).
func (l *Listener) AcceptConn() (net.Conn, *Identity, error) {
	c, err := l.ln.Accept()
	if err != nil {
		return nil, nil, err
	}
	id, err := l.i.identity(c.RemoteAddr())
	return c, id, err
}

// bridge copies in both directions and closes the write side after the end of each direction.
func bridge(overlayConn, local net.Conn) {
	var wg sync.WaitGroup
	half := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	wg.Add(2)
	go half(overlayConn, local)
	go half(local, overlayConn)
	wg.Wait()
	overlayConn.Close()
	local.Close()
}

// Close closes the listener.
func (l *Listener) Close() error { return l.ln.Close() }

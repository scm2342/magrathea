//go:build !linux

package zone

import "net"

// ingressConn returns the UDP socket of the stub. Only Linux filters by the interface (S-291; ingress_linux.go).
func ingressConn(pc net.PacketConn, _ func() string) (net.PacketConn, error) {
	return boundConn{pc}, nil
}

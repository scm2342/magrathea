//go:build !linux

package zone

import "net"

// ingressConn returns the UDP socket of the stub. Only Linux filters by the interface (S-291; ingress_linux.go).
func ingressConn(pc net.PacketConn, _ func() string) (net.PacketConn, error) {
	return boundConn{pc}, nil
}

// IfaceLookup gives the name of an interface by its index and whether it is a loopback interface (ingress_linux.go).
type IfaceLookup func(int) (string, bool, error)

// ingressConnLookup is ingressConn with a lookup of the interfaces; without Linux there is no filter.
func ingressConnLookup(pc net.PacketConn, _ func() string, _ IfaceLookup) (net.PacketConn, error) {
	return boundConn{pc}, nil
}

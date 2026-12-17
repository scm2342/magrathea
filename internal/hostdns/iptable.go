package hostdns

import (
	"encoding/binary"
	"net/netip"
)

// The rows of the tables of GetExtendedUdpTable (UDP_TABLE_OWNER_PID) and GetExtendedTcpTable
// (TCP_TABLE_OWNER_PID_LISTENER) of Windows: a count (DWORD), then the rows. An address and a port are in network order;
// the other fields are in the order of the host (little endian).
const (
	udp4RowSize = 12 // dwLocalAddr, dwLocalPort, dwOwningPid
	udp6RowSize = 28 // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, dwOwningPid
	tcp4RowSize = 24 // dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid
	tcp6RowSize = 56 // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId, dwRemotePort,
	// dwState, dwOwningPid
)

// tableOwners returns the owning PIDs of the rows of the table b with the local address addr and the port port. tcp
// selects the layout of a TCP table; the family comes from addr.
func tableOwners(b []byte, tcp bool, addr netip.Addr, port int) []uint32 {
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	size, addrOff, addrLen, portOff, pidOff := udp4RowSize, 0, 4, 4, 8
	switch {
	case tcp && addr.Is4():
		size, addrOff, portOff, pidOff = tcp4RowSize, 4, 8, 20
	case tcp:
		size, addrOff, addrLen, portOff, pidOff = tcp6RowSize, 0, 16, 20, 52
	case !addr.Is4():
		size, addrLen, portOff, pidOff = udp6RowSize, 16, 20, 24
	}
	var out []uint32
	for i := 0; i < n && 4+(i+1)*size <= len(b); i++ {
		row := b[4+i*size : 4+(i+1)*size]
		a, ok := netip.AddrFromSlice(row[addrOff : addrOff+addrLen])
		if !ok || a != addr.Unmap() || int(binary.BigEndian.Uint16(row[portOff:])) != port {
			continue
		}
		out = append(out, binary.LittleEndian.Uint32(row[pidOff:]))
	}
	return out
}

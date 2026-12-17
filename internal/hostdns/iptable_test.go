package hostdns

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

// tableRow writes a row of a table of Windows (the layout of tableOwners).
func tableRow(size, addrOff, portOff, pidOff int, addr netip.Addr, port int, pid uint32) []byte {
	row := make([]byte, size)
	copy(row[addrOff:], addr.AsSlice())
	binary.BigEndian.PutUint16(row[portOff:], uint16(port))
	binary.LittleEndian.PutUint32(row[pidOff:], pid)
	return row
}

func table(rows ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	for _, r := range rows {
		b = append(b, r...)
	}
	return b
}

// TestTableOwners (plan 52 step f): the PIDs of the sockets on an address and a port, from the tables of Windows.
func TestTableOwners(t *testing.T) {
	a4, o4 := netip.MustParseAddr("10.87.0.5"), netip.MustParseAddr("10.87.0.6")
	a6 := netip.MustParseAddr("fd00::5")
	udp4 := table(tableRow(udp4RowSize, 0, 4, 8, a4, 53, 100), tableRow(udp4RowSize, 0, 4, 8, a4, 5353, 101),
		tableRow(udp4RowSize, 0, 4, 8, o4, 53, 102), tableRow(udp4RowSize, 0, 4, 8, a4, 53, 103))
	if got := tableOwners(udp4, false, a4, 53); !slices.Equal(got, []uint32{100, 103}) {
		t.Errorf("udp4: %v", got)
	}
	udp6 := table(tableRow(udp6RowSize, 0, 20, 24, a6, 53, 200))
	if got := tableOwners(udp6, false, a6, 53); !slices.Equal(got, []uint32{200}) {
		t.Errorf("udp6: %v", got)
	}
	tcp4 := table(tableRow(tcp4RowSize, 4, 8, 20, a4, 53, 300))
	if got := tableOwners(tcp4, true, a4, 53); !slices.Equal(got, []uint32{300}) {
		t.Errorf("tcp4: %v", got)
	}
	tcp6 := table(tableRow(tcp6RowSize, 0, 20, 52, a6, 53, 400))
	if got := tableOwners(tcp6, true, a6, 53); !slices.Equal(got, []uint32{400}) {
		t.Errorf("tcp6: %v", got)
	}
	// A count larger than the data: only the complete rows.
	short := append(binary.LittleEndian.AppendUint32(nil, 5), tableRow(udp4RowSize, 0, 4, 8, a4, 53, 1)...)
	if got := tableOwners(short, false, a4, 53); !slices.Equal(got, []uint32{1}) {
		t.Errorf("short: %v", got)
	}
	if got := tableOwners(nil, false, a4, 53); got != nil {
		t.Errorf("empty: %v", got)
	}
}

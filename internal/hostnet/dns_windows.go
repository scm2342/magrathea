package hostnet

import (
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// underlayDNS returns the DNS servers of the adapters that are up (GetAdaptersAddresses), without the adapter of
// Nebula: it has no DNS server (the NRPT of Magrathea sends the zone to the stub).
func underlayDNS() ([]string, error) {
	size := uint32(15000)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|
			windows.GAA_FLAG_SKIP_MULTICAST, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []string
		for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				ip, ok := netip.AddrFromSlice(d.Address.IP())
				if !ok {
					continue
				}
				if s := ip.Unmap().String(); !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
		return out, nil
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

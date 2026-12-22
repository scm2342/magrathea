package hostnet

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
)

// FromGeneration reads the configuration of Magrathea from the generation folder cur (the agent: <dir>/current).
func FromGeneration(cur string) (*Config, error) {
	hostPEM, err := os.ReadFile(filepath.Join(cur, "host.crt"))
	if err != nil {
		return nil, err
	}
	crt, _, err := cert.UnmarshalCertificateFromPEM(hostPEM)
	if err != nil {
		return nil, err
	}
	yml, err := os.ReadFile(filepath.Join(cur, "nebula.yml"))
	if err != nil {
		return nil, err
	}
	routing, err := readOptional(filepath.Join(cur, gateway.FileName))
	if err != nil {
		return nil, err
	}
	dnsJSON, err := readOptional(filepath.Join(cur, zone.FileName))
	if err != nil {
		return nil, err
	}
	return Parse(crt.Networks(), yml, routing, dnsJSON)
}

func readOptional(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// Connected returns the connected networks of the interfaces of the host that are up, without the own overlay
// addresses (the interface of Nebula).
func Connected(overlay []netip.Prefix) ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			bits, _ := n.Mask.Size()
			if ip.Is4In6() {
				ip = ip.Unmap()
				bits -= 96
			}
			if p := netip.PrefixFrom(ip, bits); p.IsValid() {
				addrs = append(addrs, p)
			}
		}
	}
	return connectedFrom(addrs, overlay), nil
}

// Collect is the report of a host where the agent reads the generation folder cur and the interfaces (not Android:
// the core gives its own report).
func Collect(cur string) *Report {
	r := &Report{}
	c, err := FromGeneration(cur)
	if err != nil {
		r.Error = err.Error()
		c = &Config{}
	}
	r.Magrathea = c
	var overlay []netip.Prefix
	for _, a := range c.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			overlay = append(overlay, p)
		}
	}
	connected, err := Connected(overlay)
	if err != nil {
		r.Underlay.Errors = append(r.Underlay.Errors, "the interfaces: "+err.Error())
	}
	t := Table{Config: c, Connected: connected, Rules: RulesFor(runtime.GOOS)}
	r.Underlay.Networks = prefixStrings(connected)
	servers, err := underlayDNS()
	if err != nil {
		r.Underlay.Errors = append(r.Underlay.Errors, "the DNS servers: "+err.Error())
	}
	r.Underlay.DNS = t.UnderlayDNS(servers)
	r.Overlaps = t.Overlaps()
	return r
}

func prefixStrings(ps []netip.Prefix) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

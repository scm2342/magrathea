// Package zone is the overlay DNS on a device (plans/21): the file dns.json of a generation, and the stub resolver
// of the agent that answers the overlay zone from it.
package zone

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// FileName is the name of the file in a generation (next to nebula.yml).
const FileName = "dns.json"

// Modes of the DNS on a device (plans/10, plans/21).
const (
	ModeSplit = "split" // only the overlay zone goes to the stub resolver
	ModeFull  = "full"  // all names go to the stub resolver; it sends the names outside the zone to Servers (plans/24)
	ModeOff   = "off"
)

// File is the content of dns.json: the zone view of this host (from the server node), and what `magrathea nebula`
// gives systemd-resolved.
type File struct {
	Mode      string   `json:"mode"`
	Reason    string   `json:"reason,omitempty"` // why the mode is off; else a note
	Zone      string   `json:"zone,omitempty"`
	Dev       string   `json:"dev,omitempty"`       // the Nebula interface
	Addresses []string `json:"addresses,omitempty"` // the stub resolver: the overlay addresses of this host, port 53
	// Networks are the overlay networks of the certificate (S-265): the stub answers only a query from them or from
	// loopback. Empty: no check (a file of an older release).
	Networks []string `json:"networks,omitempty"`
	Records   []Record `json:"records,omitempty"`
	Servers   []string `json:"servers,omitempty"` // the mode full: the DNS servers of the admin
	Search    []string `json:"search,omitempty"`  // search domains of the link (the setting dns.search)
	// ExitFull: the mode full comes from the exit node (exit.dns), not from dns.mode. It falls back with the routes
	// of the full tunnel: while the exit node is not reachable without the kill switch, `magrathea nebula` gives the
	// link only the zone, and the other names go to the resolver of the local network.
	ExitFull bool `json:"exit_full,omitempty"`
}

// Active reports whether the stub resolver serves (the mode split or full).
func (f *File) Active() bool { return f != nil && (f.Mode == ModeSplit || f.Mode == ModeFull) }

// Record is one record of the zone view.
type Record struct {
	Name  string `json:"name"` // the full name without the final dot
	Type  string `json:"type"` // A, AAAA or CNAME
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	devRE   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
)

// ValidName reports whether s is a DNS name of lower-case labels (for example home.internal).
func ValidName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// Parse reads and checks dns.json. `magrathea nebula` gives its values to resolvectl: the check is strict.
func Parse(b []byte) (*File, error) {
	f := &File{}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("zone: %s: %w", FileName, err)
	}
	switch f.Mode {
	case ModeOff:
		return f, nil
	case ModeSplit:
	case ModeFull:
		if len(f.Servers) == 0 || len(f.Servers) > 4 {
			return nil, fmt.Errorf("zone: the mode full needs 1 to 4 servers")
		}
		for _, a := range f.Servers {
			if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, fmt.Errorf("zone: server %q", a)
			}
		}
	default:
		return nil, fmt.Errorf("zone: mode %q", f.Mode)
	}
	if len(f.Search) > 8 {
		return nil, fmt.Errorf("zone: more than 8 search domains")
	}
	for _, d := range f.Search {
		if !ValidName(d) {
			return nil, fmt.Errorf("zone: search domain %q", d)
		}
	}
	if !ValidName(f.Zone) {
		return nil, fmt.Errorf("zone: %q is not a DNS name", f.Zone)
	}
	if f.Dev != "" && !devRE.MatchString(f.Dev) { // empty: the device of Nebula (macOS, plan 51)
		return nil, fmt.Errorf("zone: interface %q", f.Dev)
	}
	if len(f.Addresses) == 0 {
		return nil, fmt.Errorf("zone: no address of the stub resolver")
	}
	for _, a := range f.Addresses {
		if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("zone: address %q", a)
		}
	}
	if len(f.Networks) > 8 {
		return nil, fmt.Errorf("zone: more than 8 overlay networks")
	}
	for _, n := range f.Networks {
		if p, err := netip.ParsePrefix(n); err != nil || p != p.Masked() || p.Bits() == 0 {
			return nil, fmt.Errorf("zone: overlay network %q", n)
		}
	}
	for _, r := range f.Records {
		if !ValidName(r.Name) || (r.Name != f.Zone && !strings.HasSuffix(r.Name, "."+f.Zone)) {
			return nil, fmt.Errorf("zone: record name %q is not in %s", r.Name, f.Zone)
		}
		switch r.Type {
		case "A", "AAAA":
			ip, err := netip.ParseAddr(r.Value)
			if err != nil || (r.Type == "A") != ip.Is4() {
				return nil, fmt.Errorf("zone: %s record %s: %q", r.Type, r.Name, r.Value)
			}
		case "CNAME":
			if !ValidName(r.Value) {
				return nil, fmt.Errorf("zone: CNAME record %s: %q", r.Name, r.Value)
			}
		default:
			return nil, fmt.Errorf("zone: record type %q", r.Type)
		}
	}
	return f, nil
}

// Marshal returns dns.json.
func (f *File) Marshal() []byte {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		panic(err) // only strings and numbers
	}
	return append(b, '\n')
}

package devservice

// The values of the commands of the services of a device (plan 61 §8), for the CLI and the web GUI.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// splitList splits a list separated by commas; empty elements are removed.
func splitList(v string) []string {
	var out []string
	for p := range strings.SplitSeq(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParsePorts reads the ports of -port: "443,8443=127.0.0.1:9443" (a port with an optional local backend).
func ParsePorts(v string) ([]uint32, map[uint32]string, error) {
	var ports []uint32
	backends := map[uint32]string{}
	for _, item := range splitList(v) {
		port, backend, withBackend := strings.Cut(item, "=")
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, nil, fmt.Errorf("the port %q is not a TCP port", port)
		}
		ports = append(ports, uint32(p))
		if withBackend {
			backends[uint32(p)] = backend
		}
	}
	if len(ports) == 0 {
		return nil, nil, errors.New("-port is necessary")
	}
	return ports, backends, nil
}

// ParseAudience reads -to: groups of the offer, and the keyword own (the other devices of the same user).
func ParseAudience(v string) (groups []string, own bool) {
	for _, g := range splitList(v) {
		if g == "own" {
			own = true
		} else {
			groups = append(groups, g)
		}
	}
	return groups, own
}

// ParseLifetime reads a time like 30m, 8h or 7d (d: 24 h); empty is 0.
func ParseLifetime(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(v, "d"); ok {
		d, err := strconv.ParseUint(n, 10, 16)
		if err != nil || d == 0 {
			return 0, fmt.Errorf("the time %q (for example 30m, 8h or 7d)", v)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("the time %q (for example 30m, 8h or 7d)", v)
	}
	return d, nil
}

// ParseUntil reads -until: a time from now (8h, 7d), a date (2006-01-02, the start of the day in the local time zone)
// or a time in RFC 3339.
func ParseUntil(v string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, v, time.Local); err == nil {
		return t, nil
	}
	d, err := ParseLifetime(v)
	if err != nil || d == 0 {
		return time.Time{}, fmt.Errorf("-until %q: a time (8h, 7d), a date (2026-12-31) or a time in RFC 3339", v)
	}
	return now.Add(d), nil
}

// ParsePortRanges reads -ports of allow: "3000-3999,8080".
func ParsePortRanges(v string) ([]*localv1.PortRange, error) {
	var out []*localv1.PortRange
	for _, item := range splitList(v) {
		from, to, isRange := strings.Cut(item, "-")
		if !isRange {
			to = from
		}
		f, err1 := strconv.ParseUint(from, 10, 16)
		t, err2 := strconv.ParseUint(to, 10, 16)
		if err1 != nil || err2 != nil || f == 0 || f > t {
			return nil, fmt.Errorf("the port range %q", item)
		}
		out = append(out, &localv1.PortRange{From: uint32(f), To: uint32(t)})
	}
	if len(out) == 0 {
		return nil, errors.New("-ports is necessary")
	}
	return out, nil
}

// AllowRequest makes the request of the pre-approval from its values (services allow, the web GUI).
func AllowRequest(clearIt bool, portList, to, until string, now time.Time) (*localv1.SetServiceAllowRequest, error) {
	if clearIt {
		if portList != "" || to != "" || until != "" {
			return nil, errors.New("-clear has no other flags")
		}
		return &localv1.SetServiceAllowRequest{Clear: true}, nil
	}
	ranges, err := ParsePortRanges(portList)
	if err != nil {
		return nil, err
	}
	groups, own := ParseAudience(to)
	if len(groups) == 0 && !own {
		return nil, errors.New("-to is necessary")
	}
	if until == "" {
		return nil, errors.New("-until is necessary")
	}
	end, err := ParseUntil(until, now)
	if err != nil {
		return nil, err
	}
	return &localv1.SetServiceAllowRequest{Allow: &localv1.ServiceAllow{Ports: ranges, Own: own, Groups: groups,
		UntilMs: end.UnixMilli()}}, nil
}

// OfferedServices is the number of the services of a configuration bundle in the overlay (an end in the future or
// none): the value of GetStatusResponse.services_offered, also for `magrathea status` from the state directory.
func OfferedServices(b *apiv1.ConfigBundle, now time.Time) uint32 {
	var n uint32
	for _, s := range b.GetServices() {
		if s.GetEndMs() == 0 || s.GetEndMs() > now.UnixMilli() {
			n++
		}
	}
	return n
}

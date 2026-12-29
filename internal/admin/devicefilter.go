package admin

// The state filter of the device lists (release 0.27): the web GUI, the TUI and admin device list hide the revoked
// devices by default, as admin user list hides the removed users.

import (
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/labels"
)

// DeviceStateFilters are the values of the state filter: "current" (all but the revoked devices; the default),
// "waiting" (the devices that wait for a person), each state, "service" (the proxies of the Kubernetes Services and
// the instances of the workload classes that are not revoked), "short-limit" (the user devices with a confirmation limit of 24 hours or shorter
// that are not revoked, plan 68 §5), and "all".
var DeviceStateFilters = []string{"current", "waiting", "active", "pending", "quarantined", "suspended", "requested",
	"lapsed", "revoked", "service", "short-limit", "all"}

// DeviceStateName is the state of a device in lower case ("active", "revoked", ...).
func DeviceStateName(s apiv1.DeviceState) string { return labels.State(s) }

// ParseDeviceStateFilter checks a value of the state filter; "" is "current".
func ParseDeviceStateFilter(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "current", nil
	}
	if !slices.Contains(DeviceStateFilters, s) {
		return "", fmt.Errorf("unknown state %q (one of %s)", s, strings.Join(DeviceStateFilters, ", "))
	}
	return s, nil
}

// MatchDeviceState is true when the filter selects the device. An unknown filter selects all.
func MatchDeviceState(d *apiv1.Device, filter string) bool {
	st := d.GetState()
	switch filter {
	case "", "current":
		return st != apiv1.DeviceState_DEVICE_STATE_REVOKED
	case "all":
		return true
	case "service":
		return (d.GetK8SService() != "" || d.GetWorkloadClass() != "") && st != apiv1.DeviceState_DEVICE_STATE_REVOKED
	case "short-limit":
		return ShortLimitDevice(d) && st != apiv1.DeviceState_DEVICE_STATE_REVOKED
	case "waiting": // an approval, a promotion, the confirmation of an OIDC device (S-16), or of an idle device (0.28)
		// Plan 68 §5 (CON-16): the ended network access of a short limit waits for the login of its owner, not for an
		// admin.
		return st == apiv1.DeviceState_DEVICE_STATE_PENDING || st == apiv1.DeviceState_DEVICE_STATE_QUARANTINED ||
			st == apiv1.DeviceState_DEVICE_STATE_REQUESTED || d.GetRestrictedUntilMs() > 0 || d.GetOidcUnconfirmed() ||
			d.GetIdleReason() != "" && !(ShortLimitDevice(d) && !strings.HasPrefix(d.GetIdleReason(), "idle"))
	}
	if !slices.Contains(DeviceStateFilters, filter) {
		return true
	}
	return DeviceStateName(st) == filter
}

// DeviceFilter are the filters of the device lists of the CLI and MCP (plan 67 B22, question 587): the state filter
// (MatchDeviceState), the owner (a login, or profile:<name>), a group (of the owner or of the device itself), and the
// start of the name. An empty field selects all.
type DeviceFilter struct {
	State, Owner, Group, Name string
}

// Match reports whether the filter selects the device.
func (f DeviceFilter) Match(d *apiv1.Device) bool {
	return MatchDeviceState(d, f.State) && (f.Owner == "" || d.GetOwner() == f.Owner) &&
		(f.Group == "" || slices.Contains(d.GetGroups(), f.Group) || slices.Contains(d.GetDeviceGroups(), f.Group)) &&
		strings.HasPrefix(d.GetName(), f.Name)
}

// ResolveProfile sets the owner profile:<name> to profile:<ID> (the owner of a device of a profile is the ID of the
// profile; a name that no profile has stays, and selects no device).
func (f *DeviceFilter) ResolveProfile(profiles []*apiv1.Profile) {
	name, ok := strings.CutPrefix(f.Owner, "profile:")
	if !ok {
		return
	}
	for _, p := range profiles {
		if p.GetName() == name {
			f.Owner = "profile:" + p.GetId()
			return
		}
	}
}

// K8sServiceText names the Service of a proxy of a Kubernetes Service (the kind service, plan 56); "" for another
// device.
func K8sServiceText(d *apiv1.Device) string {
	if d.GetK8SService() == "" {
		return ""
	}
	return "service " + d.GetK8SService() + " of the Kubernetes cluster " + d.GetK8SCluster()
}

// WorkloadInstanceText names the class of an instance of a workload class and the place of its keys (plan 73); ""
// for another device.
func WorkloadInstanceText(d *apiv1.Device) string {
	if d.GetWorkloadClass() == "" {
		return ""
	}
	return "instance of the workload class " + d.GetWorkloadClass() + " (keys: " + d.GetWorkloadKeys() + ")"
}

// ServiceIdentity is the identity of a service on its host (plan 61 §10): a row of the device lists of the kind
// service, after the devices. It is not a device: it has no actions of a device (the page Services has them).
type ServiceIdentity struct {
	Name    string   `json:"name"` // the full name in the overlay
	Host    string   `json:"host"`
	Service string   `json:"service"`
	State   string   `json:"state"` // the state of the service: pending, active or stopped
	Runs    bool     `json:"runs"`  // a host of the policy now
	IP4     string   `json:"ip4,omitempty"`
	IP6     string   `json:"ip6,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Proxy   string   `json:"proxy,omitempty"` // S-430: the state of the proxy when it does not run (RunStateText)
	// SigningKey: the host recorded a signing key: a TCP backend gets the signed identity of the caller (plan 71 §8).
	SigningKey bool `json:"signing_key,omitempty"`
}

// ServiceIdentities are the identities of the services for a state filter of the device lists ("" is current):
// current, all and service give each identity of a service that is not removed; waiting and pending the identities
// of a pending service; active the identities in the overlay. The other filters give none.
func ServiceIdentities(v *apiv1.ListDeviceServicesResponse, filter string) []ServiceIdentity {
	var out []ServiceIdentity
	for _, s := range v.GetServices() {
		if s.GetState() == "removed" {
			continue
		}
		for _, id := range s.GetIdentities() {
			i := ServiceIdentity{Name: id.GetName(), Host: id.GetHostName(), Service: s.GetName(), State: s.GetState(),
				Runs: id.GetRuns(), IP4: id.GetIp4(), IP6: id.GetIp6(), Groups: s.GetGroups(),
				Proxy:      RunStateText(id.GetProxyState(), id.GetProxyReason(), id.GetProxyReportedMs()),
				SigningKey: id.GetSigningKey()}
			switch filter {
			case "", "current", "all", "service":
			case "waiting", "pending":
				if i.State != "pending" {
					continue
				}
			case "active":
				if !i.Runs {
					continue
				}
			default:
				continue
			}
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(a, b ServiceIdentity) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// StateText is the state of an identity in the device lists: "<state>, service <name> of <host>" (the state first:
// the lists show the first word as the state).
func (i ServiceIdentity) StateText() string {
	t := i.State + ", service " + i.Service + " of " + i.Host
	switch {
	case i.State == "active" && !i.Runs:
		t += ", not in the overlay"
	case i.State == "active" && i.Proxy != "":
		t += ", the proxy " + i.Proxy
	}
	if i.SigningKey {
		t += ", signing key"
	}
	return t
}

// ServiceIdentitiesOf is ServiceIdentities of an answer of DeviceServices. An older node (no call) and a role without
// the right give no identities and no error: the device list stays complete without them.
func ServiceIdentitiesOf(v *apiv1.ListDeviceServicesResponse, err error, filter string) ([]ServiceIdentity, error) {
	switch connect.CodeOf(err) {
	case connect.CodeUnimplemented, connect.CodePermissionDenied:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ServiceIdentities(v, filter), nil
}

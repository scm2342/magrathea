package consent

// The grants of one device (release 0.40, plan 47 §6.2, §6.3, question 423): the carrier grant and the locked settings.
// One document of each type for the network; each device of a user gets its own version, with the device ID and its
// content (its roles, or its locks) in the hash. Magrathea makes the text from the content (the generator).

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

const (
	// TypeCarrier is the carrier grant (§6.2): the device of a user carries the traffic of others.
	TypeCarrier = "carrier"
	// TypeLockedSettings is the grant of the locked settings (§6.3).
	TypeLockedSettings = "locked-settings"
	// CarrierGenerator and LockedGenerator are the versions of the generated texts.
	CarrierGenerator = 1
	LockedGenerator  = 1
)

// DeviceGrantTypes are the grant types with a version for each device.
var DeviceGrantTypes = []string{TypeCarrier, TypeLockedSettings}

// NormalizeCarrier returns the roles sorted, each name once.
func NormalizeCarrier(c *signv1.Carrier) *signv1.Carrier {
	return &signv1.Carrier{Routes: slices.Compact(slices.Sorted(slices.Values(c.GetRoutes()))),
		ExitNodes: slices.Compact(slices.Sorted(slices.Values(c.GetExitNodes()))), Networks: c.GetNetworks()}
}

// Networks is the canonical form of the networks of a route in the content: sorted, separated by commas.
func Networks(cidrs []string) string { return strings.Join(slices.Sorted(slices.Values(cidrs)), ",") }

// NormalizeLocked returns the locks sorted by the key (the last value of a key wins).
func NormalizeLocked(l *signv1.LockedSettings) *signv1.LockedSettings {
	m := map[string]string{}
	for _, s := range l.GetSettings() {
		m[s.GetKey()] = s.GetValue()
	}
	out := &signv1.LockedSettings{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out.Settings = append(out.Settings, &signv1.LockedSetting{Key: k, Value: m[k]})
	}
	return out
}

// CarrierText is the text of the roles of a device (generator version 1).
func CarrierText(c *signv1.Carrier) string {
	var b strings.Builder
	b.WriteString("With this grant, this device can carry the traffic of other users and devices of the network:\n")
	for _, r := range c.GetRoutes() {
		fmt.Fprintf(&b, "- as a subnet gateway for the route %s (the networks %s)\n", r,
			strings.ReplaceAll(c.GetNetworks()[r], ",", ", "))
	}
	for _, e := range c.GetExitNodes() {
		fmt.Fprintf(&b, "- as the exit node %s (the internet traffic of the users that use it)\n", e)
	}
	b.WriteString("The traffic of others then goes through this device; the network can see that it comes from this " +
		"device. A new route or exit node needs a new acceptance. You can withdraw this grant at each time: the device " +
		"then stops these roles at once.\n")
	return b.String()
}

// LockedText is the text of the locks of a device (generator version 1).
func LockedText(l *signv1.LockedSettings) string {
	var b strings.Builder
	b.WriteString("With this grant, the admin of the network fixes these settings of this device; you can not change " +
		"them on the device:\n")
	for _, s := range l.GetSettings() {
		fmt.Fprintf(&b, "- %s: %s\n", s.GetKey(), s.GetValue())
	}
	b.WriteString("A new lock needs a new acceptance; until then, you can change the setting. You can withdraw this " +
		"grant at each time; a required grant then restricts the device after the grace period.\n")
	return b.String()
}

// DeviceGrantText is the text of the version of a device: the own text of the admin (can be empty), then the
// generated text of the content.
func DeviceGrantText(own string, d *apiv1.Document) string {
	switch d.GetType() {
	case TypeCarrier:
		return WithOwn(own, CarrierText(d.GetCarrier()))
	case TypeLockedSettings:
		return WithOwn(own, LockedText(d.GetLockedSettings()))
	}
	return own
}

// CheckDeviceGrant checks a version of a device: the generator, the device and the text of its content (the user
// reads the content that the agent applies).
func CheckDeviceGrant(d *apiv1.Document, deviceID string) error {
	want := map[string]uint32{TypeCarrier: CarrierGenerator, TypeLockedSettings: LockedGenerator}[d.GetType()]
	if want == 0 || d.GetGenerator() != want {
		return fmt.Errorf("the grant %s: type %q, generator %d", d.GetId(), d.GetType(), d.GetGenerator())
	}
	if d.GetDeviceId() != deviceID {
		return fmt.Errorf("the grant %s: the version of device %q, not of this device", d.GetId(), d.GetDeviceId())
	}
	gen := CarrierText(d.GetCarrier())
	if d.GetType() == TypeLockedSettings {
		gen = LockedText(d.GetLockedSettings())
	}
	if !strings.HasSuffix(d.GetText(), gen) {
		return fmt.Errorf("the grant %s: the text does not have the text of its content", d.GetId())
	}
	return nil
}

// CarrierHas reports whether the accepted roles have the exit node with the name.
func CarrierHas(c *signv1.Carrier, exitNode string) bool {
	return slices.Contains(c.GetExitNodes(), exitNode)
}

// CarrierHasRoute reports whether the accepted roles have the route with the name and these networks (S-224).
func CarrierHasRoute(c *signv1.Carrier, route string, cidrs []string) bool {
	return slices.Contains(c.GetRoutes(), route) && c.GetNetworks()[route] == Networks(cidrs)
}

// LockHas reports whether the accepted locks have the key with the value.
func LockHas(l *signv1.LockedSettings, key, value string) bool {
	return slices.ContainsFunc(l.GetSettings(), func(s *signv1.LockedSetting) bool {
		return s.GetKey() == key && s.GetValue() == value
	})
}

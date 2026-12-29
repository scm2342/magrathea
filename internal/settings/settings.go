// Package settings is the catalogue of the client settings and the resolution of their layers (plans/10, plans/24,
// ADR-0017): network defaults → profile or group → device → the user override on the device. It is pure: the FSM,
// the server and the agent use the same code.
package settings

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Override rules.
const (
	Simple   = "simple"
	Advanced = "advanced"
	Locked   = "locked"
)

// Layers, in the order of the resolution.
const (
	LayerNetwork = "network"
	LayerProfile = "profile"
	LayerGroup   = "group"
	LayerDevice  = "device"
)

// Def is one setting of the catalogue.
type Def struct {
	Key     string
	Default string // JSON
	Rule    string // the default override rule
	// AdminOnly: only the admin sets it (exit.mode, exit.nodes); its rule is always locked.
	AdminOnly bool
	// Choices: the values of a setting with a fixed set (a JSON string, one of them); the check comes from it, and a
	// frontend shows a choice. Empty: check decides.
	Choices []string
	check   func(string) (string, error) // canonical JSON
	Doc     string
	// Since: the feature of the node gate (plan 23) that this key needs; the state machine refuses the key until all
	// server nodes know it (release 0.28: the first key after the gate). Empty: a base key.
	Since string
}

var (
	label   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

func oneOf(vals ...string) func(string) (string, error) {
	return func(raw string) (string, error) {
		var s string
		if err := json.Unmarshal([]byte(raw), &s); err != nil || !slices.Contains(vals, s) {
			return "", fmt.Errorf("one of %s", strings.Join(vals, ", "))
		}
		return strconv.Quote(s), nil
	}
}

// list checks a JSON list of strings (at most max), each with item; sorted and without duplicates when sorted.
func list(max int, sorted bool, item func(string) (string, error)) func(string) (string, error) {
	return func(raw string) (string, error) {
		var in []string
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			return "", fmt.Errorf("a list of strings")
		}
		if len(in) > max {
			return "", fmt.Errorf("at most %d items", max)
		}
		out := []string{}
		for _, v := range in {
			c, err := item(v)
			if err != nil {
				return "", fmt.Errorf("%q: %v", v, err)
			}
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
		if sorted {
			slices.Sort(out)
		}
		b, _ := json.Marshal(out)
		return string(b), nil
	}
}

func labelItem(s string) (string, error) {
	if !label.MatchString(s) {
		return "", fmt.Errorf("a DNS label")
	}
	return s, nil
}

func addrItem(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return "", fmt.Errorf("an IP address")
	}
	return a.Unmap().String(), nil
}

func cidrItem(s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p != p.Masked() {
		return "", fmt.Errorf("a network in canonical form")
	}
	if p.Bits() == 0 {
		return "", fmt.Errorf("the default route is the exit node")
	}
	return p.String(), nil
}

func nameItem(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if len(s) > 253 || !dnsName.MatchString(s) {
		return "", fmt.Errorf("a DNS name")
	}
	return s, nil
}

func selection(raw string) (string, error) {
	var s string
	if err := json.Unmarshal([]byte(raw), &s); err != nil || (s != "default" && s != "off" && !label.MatchString(s)) {
		return "", fmt.Errorf("default, off or the name of an exit node")
	}
	return strconv.Quote(s), nil
}

func port(raw string) (string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("a number from 0 to 65535")
	}
	return strconv.Itoa(n), nil
}

// endpointItem is host:port: an address or a DNS name, and a port from 1 to 65535.
func endpointItem(s string) (string, error) {
	host, p, err := net.SplitHostPort(s)
	n, perr := strconv.Atoi(p)
	if err != nil || perr != nil || n < 1 || n > 65535 || host == "" {
		return "", fmt.Errorf("host:port")
	}
	if a, err := addrItem(host); err == nil {
		return net.JoinHostPort(a, p), nil
	}
	h, err := nameItem(host)
	if err != nil {
		return "", fmt.Errorf("host:port")
	}
	return net.JoinHostPort(h, p), nil
}

func mtu(raw string) (string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1280 || n > 9000 {
		return "", fmt.Errorf("a number from 1280 to 9000")
	}
	return strconv.Itoa(n), nil
}

// Catalogue is the settings of release 0.8 (plans/24, question 105), sorted by key.
var Catalogue = []Def{
	// Plan 68 §4.6 (ADR-0099, question 595): with a confirmation limit of 24 hours or shorter, an explicit disconnect of
	// the user ends the network access on this device until a login on it. Not a control (a modified client keeps its
	// certificate); the admin can lock it.
	{Key: "connection.end_session", Default: `"off"`, Rule: Simple, Choices: []string{"on", "off"},
		Since: "setting/end-session", Doc: "End the network access at a disconnect (on, off). Only with a confirmation " +
			"limit of 24 hours or shorter. Not a control: a modified client keeps its certificate."},
	// Release 0.33 (ADR-0066, ADR-0070): the user may disconnect the device (Nebula off, the agent silent); deny keeps
	// it always on. With exit.mode required or the kill switch on, the default is deny (the agent decides it, P-09).
	{Key: "connection.user_disconnect", Default: `"allow"`, Rule: Simple, Choices: []string{"allow", "deny"},
		Since: "setting/user-disconnect", Doc: "the user may disconnect the device (allow, deny: always on)"},
	// Plan 75 §7 (ADR-0103, question 645): deny refuses the local diagnostic capture on this device. Not a control (a
	// person with root captures with other tools); the admin can lock it.
	{Key: "debug.capture", Default: `"allow"`, Rule: Simple, Choices: []string{"allow", "deny"},
		Since: "setting/debug-capture", Doc: "the user may start a local diagnostic capture (allow, deny). Not a " +
			"control: root on the device can capture with other tools."},
	{Key: "dns.mode", Default: `"split"`, Rule: Advanced, Choices: []string{"split", "full", "off"},
		Doc: "split: only the overlay zone; full: all names to dns.servers; off: Magrathea does not change the DNS"},
	{Key: "dns.search", Default: `[]`, Rule: Advanced, check: list(8, false, nameItem), Doc: "search domains of the overlay link"},
	{Key: "dns.servers", Default: `[]`, Rule: Advanced, check: list(4, false, addrItem), Doc: "the DNS servers of the mode full"},
	{Key: "exit.dns", Default: `"default"`, Rule: Advanced, Choices: []string{"default", "servers", "keep"},
		Doc: "while an exit node is in use: servers (all names to dns.servers; the default when there are servers) or keep"},
	{Key: "exit.kill_switch", Default: `"default"`, Rule: Advanced, Choices: []string{"default", "on", "off"},
		Doc: "default: on for the mode required, else off"},
	{Key: "exit.local_network", Default: `"allow"`, Rule: Simple, Choices: []string{"allow", "block"},
		Doc: "block: the local network goes through the exit node too"},
	{Key: "exit.mode", Default: `"off"`, Rule: Locked, AdminOnly: true, Choices: []string{"off", "optional", "default-on", "required"},
		Doc: "the exit node mode (the admin)"},
	{Key: "exit.nodes", Default: `[]`, Rule: Locked, AdminOnly: true, check: list(16, false, labelItem),
		Doc: "the offered exit nodes (the admin)"},
	{Key: "exit.selection", Default: `"default"`, Rule: Simple, check: selection,
		Doc: "the exit node in use: default (of the mode), off, or a name"},
	{Key: "listen.advertise", Default: `[]`, Rule: Locked, AdminOnly: true, check: list(4, false, endpointItem),
		Doc: "the public addresses of this device (a port forward to listen.port), for the lighthouses (the admin)"},
	{Key: "listen.port", Default: `0`, Rule: Locked, AdminOnly: true, check: port,
		Doc: "the UDP port of Nebula on this device; 0: random (the admin; a port forward needs a fixed one)"},
	{Key: "log.level", Default: `"info"`, Rule: Simple, Choices: []string{"error", "warning", "info", "debug"}, Doc: "the log level of Nebula"},
	{Key: "punchy", Default: `"on"`, Rule: Advanced, Choices: []string{"on", "off"}, Since: "op/74",
		Doc: "off: Nebula does not punch holes for direct paths (on: it punches and responds)"},
	{Key: "relay.use", Default: `"on"`, Rule: Advanced, Choices: []string{"on", "off"},
		Doc: "off: this device does not use the relays of the network, and others do not reach it through them"},
	{Key: "routes.additional", Default: `[]`, Rule: Advanced, check: list(16, true, cidrItem),
		Doc: "networks through the exit node in use, also without the full tunnel"},
	{Key: "routes.excluded", Default: `[]`, Rule: Advanced, check: list(16, true, cidrItem), Doc: "networks not through the exit node"},
	{Key: "routes.forced", Default: `[]`, Rule: Advanced, check: list(32, true, labelItem),
		Doc: "routes through the overlay also when their network is a local network of this device"},
	{Key: "routes.unused", Default: `[]`, Rule: Advanced, check: list(32, true, labelItem), Doc: "routes that this device does not use"},
	{Key: "tun.mtu", Default: `1300`, Rule: Advanced, check: mtu, Doc: "the MTU of the Nebula interface"},
}

// Lookup returns the setting with the key, or nil.
func Lookup(key string) *Def {
	for i := range Catalogue {
		if Catalogue[i].Key == key {
			return &Catalogue[i]
		}
	}
	return nil
}

// Check returns the canonical JSON of a value of the setting.
func (d *Def) Check(raw string) (string, error) {
	check := d.check
	if len(d.Choices) > 0 {
		check = oneOf(d.Choices...)
	}
	c, err := check(raw)
	if err != nil {
		return "", fmt.Errorf("setting %s: %v", d.Key, err)
	}
	return c, nil
}

// CheckRule checks an override rule of the setting ("" is no rule).
func (d *Def) CheckRule(rule string) error {
	switch {
	case rule == "":
		return nil
	case rule != Simple && rule != Advanced && rule != Locked:
		return fmt.Errorf("setting %s: rule %q (simple, advanced or locked)", d.Key, rule)
	case d.AdminOnly && rule != Locked:
		return fmt.Errorf("setting %s: only the admin sets it; its rule is locked", d.Key)
	}
	return nil
}

// Entry is the value and/or the rule of a setting in one layer.
type Entry struct {
	Layer    string // network, profile, group or device
	Target   string // the name of the profile or group, or empty
	Key      string
	Value    string // JSON; empty: no value
	Rule     string // empty: no rule
	Priority int    // the group layer (question 107); the offers of exit nodes too
}

func (e Entry) source() string {
	if e.Target == "" {
		return e.Layer
	}
	return e.Layer + ":" + e.Target
}

// Effective is the resolved setting of a device.
type Effective struct {
	Key, Value, Rule string
	Source           string // the layer of the value ("default": the catalogue)
}

func layerRank(l string) int {
	switch l {
	case LayerNetwork:
		return 0
	case LayerProfile, LayerGroup:
		return 1
	}
	return 2
}

// order sorts the entries of a key in the order of the resolution: the later one replaces the earlier one. In the
// profile/group layer: the lower priority first, then the group before the profile, then the group name in the
// reverse order (thus the highest priority wins, then the profile, then the first group name; question 107).
func order(a, b Entry) int {
	if c := layerRank(a.Layer) - layerRank(b.Layer); c != 0 {
		return c
	}
	if c := a.Priority - b.Priority; c != 0 {
		return c
	}
	if a.Layer != b.Layer {
		if a.Layer == LayerGroup {
			return -1
		}
		return 1
	}
	return strings.Compare(b.Target, a.Target)
}

// Resolve returns the effective settings of all keys of the catalogue, and the conflicts: entries of the
// profile/group layer with the same priority and different values (for the review, question 107).
func Resolve(entries []Entry) (map[string]Effective, []string) {
	out := map[string]Effective{}
	var conflicts []string
	for _, d := range Catalogue {
		eff := Effective{Key: d.Key, Value: d.Default, Rule: d.Rule, Source: "default"}
		var es []Entry
		for _, e := range entries {
			if e.Key == d.Key {
				es = append(es, e)
			}
		}
		slices.SortStableFunc(es, order)
		for i, e := range es {
			if e.Value != "" {
				eff.Value, eff.Source = e.Value, e.source()
			}
			if e.Rule != "" && !d.AdminOnly {
				eff.Rule = e.Rule
			}
			if i > 0 && e.Value != "" && layerRank(e.Layer) == 1 {
				p := es[i-1]
				if layerRank(p.Layer) == 1 && p.Priority == e.Priority && p.Value != "" && p.Value != e.Value {
					conflicts = append(conflicts, fmt.Sprintf("%s: %s and %s have the same priority %d and different values; %s wins",
						d.Key, p.source(), e.source(), e.Priority, e.source()))
				}
			}
		}
		out[d.Key] = eff
	}
	return out, conflicts
}

// Applies reports whether a user override of the setting applies: the rule is simple, or advanced with the
// advanced mode of the device.
func (e Effective) Applies(advanced bool) bool {
	return e.Rule == Simple || (e.Rule == Advanced && advanced)
}

// String returns the value as a string (for a JSON string), else the JSON.
func String(raw string) string {
	var s string
	if json.Unmarshal([]byte(raw), &s) == nil {
		return s
	}
	return raw
}

// Strings returns a JSON list of strings (nil for another value).
func Strings(raw string) []string {
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// Parse makes the JSON of a value that a user typed: a string, a number, or a list separated by commas (for a
// setting with a list value). The result still needs Check.
func (d *Def) Parse(text string) string {
	if strings.HasPrefix(d.Default, "[") {
		parts := []string{}
		for _, p := range strings.Split(text, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		b, _ := json.Marshal(parts)
		return string(b)
	}
	if strings.HasPrefix(d.Default, `"`) {
		return strconv.Quote(text)
	}
	return text
}

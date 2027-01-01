package statemodel

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// rowsNet is a model of a network for the tests of IdentityRows: 10.87.0.0/16, fd00::/64, the zone home.internal.
type rowsNet struct {
	model *policy.Model
	data  *IdentityData
	hc    *policy.HostConfig
}

func addr4(n int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("10.87.0.%d", n)) }
func addr6(n int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("fd00::%x", n)) }

func newRowsNet() *rowsNet {
	r := &rowsNet{model: &policy.Model{}, data: &IdentityData{Keys: CallerKeys{}, Zone: "home.internal",
		Prefix4: netip.MustParsePrefix("10.87.0.0/16"), Prefix6: netip.MustParsePrefix("fd00::/64"),
		Unmanaged: map[string]bool{}, Addrs: map[string][2]netip.Addr{}}}
	r.hc = &policy.HostConfig{}
	r.hc.Firewall.Inbound = []policy.FirewallRule{{Port: "443", Proto: "tcp", Group: "dev"},
		{Port: "443", Proto: "tcp", Host: "kiosk.home.internal"}, {Port: "443", Proto: "tcp", CIDR: "192.0.2.0/24"},
		{Port: "443", Proto: "tcp", Group: "u:carol"}}
	return r
}

// device adds a device of the model with the host number n (login: a device of a user), with a key.
func (r *rowsNet) device(id, name, login string, n int, groups ...string) *policy.Host {
	h := policy.Host{ID: id, Device: name, Operational: true, IP4: addr4(n), IP6: addr6(n),
		Groups: append([]string{policy.GroupMember}, groups...)}
	h.CertName = CertName(name, login, r.data.Zone)
	if login != "" {
		h.Groups = append(h.Groups, "u:"+login)
	}
	r.model.Hosts = append(r.model.Hosts, h)
	r.data.Keys[id] = []byte("key-" + id)
	return &r.model.Hosts[len(r.model.Hosts)-1]
}

func (r *rowsNet) rows(only string) ([]*apiv1.ServiceCaller, *apiv1.IdentityCertPath) {
	return r.data.IdentityRows(r.model, r.hc, "svc_self", only)
}

// rowText is a short text of a row: the name, or "addr" for a row with only the addresses, and the addresses.
func rowText(c *apiv1.ServiceCaller) string {
	name := c.GetName()
	if c.GetCertName() == "" {
		name = "addr"
	}
	return name + "@" + c.GetIp4() + "/" + c.GetIp6()
}

func rowsText(rows []*apiv1.ServiceCaller) string {
	var out []string
	for _, c := range rows {
		out = append(out, rowText(c))
	}
	return strings.Join(out, " ")
}

// TestIdentityRows (plan 77 §4.3, ADR-0104 item 3): the rows of the mode certificate: each server node (also outside
// the audience), each unmanaged device (also after it left the audience), each device with an unsafe network, and
// each subject with a reduction (a reduction of a group only with the group in the audience); the row of today of
// the current holder of the address, else a row with only the addresses; never two rows for one address.
func TestIdentityRows(t *testing.T) {
	r := newRowsNet()
	r.device("dev_alice", "laptop", "alice", 20, "dev")
	r.device("dev_bob", "pc", "bob", 21)    // not in the audience
	r.device("dev_gw", "gw", "", 22, "dev") // a gateway of the audience
	r.model.Hosts[len(r.model.Hosts)-1].UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	r.device("dev_um1", "cam", "", 23, "dev") // an unmanaged device of the audience
	r.device("dev_um2", "printer", "", 24)    // an unmanaged device that left the audience
	r.data.Unmanaged["dev_um1"], r.data.Unmanaged["dev_um2"] = true, true
	r.model.Hosts = append(r.model.Hosts, policy.Host{ID: "nod_a", Node: "lh1", CertName: "nod_a", Operational: true,
		Server: true, IP4: addr4(1), IP6: addr6(1), Groups: []string{policy.GroupMember}})
	r.data.Keys["nod_a"] = []byte("key-node")
	r.device("dev_new", "tablet", "dave", 25, "dev") // holds the address of the revoked device dev_old

	rows, path := r.rows("")
	if got, want := rowsText(rows), "addr@10.87.0.1/fd00::1 gw@10.87.0.22/fd00::16 cam@10.87.0.23/fd00::17 "+
		"addr@10.87.0.24/fd00::18"; got != want {
		t.Errorf("the rows without a reduction:\n%s\nwant\n%s", got, want)
	}
	if len(path.GetNoCertHosts()) != 0 {
		t.Errorf("no_cert_hosts without a lease: %v", path.GetNoCertHosts())
	}

	// The reductions: a group outside the audience (no row), a group of the audience, the whole subject of a device
	// that is not in the audience (a row with only the addresses), a revoked device whose address has a new holder
	// (the row of the holder), a revoked device without a holder, a token (no row).
	r.data.Reductions = []Reduction{{Subject: "dev_alice", Group: "ops"}, {Subject: "dev_bob"}, {Subject: "dev_old"},
		{Subject: "dev_gone"}, {Subject: "tok_x"}}
	r.data.Addrs["dev_old"] = [2]netip.Addr{addr4(25), addr6(25)}
	r.data.Addrs["dev_gone"] = [2]netip.Addr{addr4(40), addr6(40)}
	rows, _ = r.rows("")
	if got, want := rowsText(rows), "addr@10.87.0.1/fd00::1 gw@10.87.0.22/fd00::16 cam@10.87.0.23/fd00::17 "+
		"addr@10.87.0.24/fd00::18 tablet@10.87.0.25/fd00::19 addr@10.87.0.21/fd00::15 addr@10.87.0.40/ "+
		"addr@/fd00::28"; got != sortedText(want) {
		t.Errorf("the rows with reductions:\n%s\nwant\n%s", got, sortedText(want))
	}
	r.data.Reductions = []Reduction{{Subject: "dev_alice", Group: "dev"}}
	if rows, _ = r.rows(""); !strings.Contains(rowsText(rows), "laptop@10.87.0.20/fd00::14") {
		t.Errorf("a reduction of a group of the audience: %s", rowsText(rows))
	}
	// The audience own without the option: a reduced device of another login gets a row with only the addresses.
	if rows, _ = r.rows("carol"); !strings.Contains(rowsText(rows), "addr@10.87.0.20/fd00::14") {
		t.Errorf("a reduced device of another login: %s", rowsText(rows))
	}
	for _, c := range rows {
		if c.GetCertName() != "" && c.GetLogin() != "" && c.GetLogin() != "carol" {
			t.Errorf("a row of another login: %v", c)
		}
	}
}

// sortedText sorts the rows of a text as IdentityRows sorts them (by the IPv4 address as text, then IPv6).
func sortedText(s string) string {
	parts := strings.Fields(s)
	slices.SortFunc(parts, func(a, b string) int {
		_, x, _ := strings.Cut(a, "@")
		_, y, _ := strings.Cut(b, "@")
		return strings.Compare(x, y)
	})
	return strings.Join(parts, " ")
}

// TestIdentityRowsLeases (question 660): no_cert_hosts has the host numbers of the leases and of each host:<n>
// reduction without a holder, as sorted ranges; a host number with a holder gets the row of the holder. A reduction
// that the builder can not place closes the path of the certificate (each host number).
func TestIdentityRowsLeases(t *testing.T) {
	r := newRowsNet()
	r.device("dev_alice", "laptop", "alice", 50, "dev")
	r.data.Leases = []uint32{16, 17, 18, 30}
	r.data.Reductions = []Reduction{{Subject: LeasePrefix + "nod_a", Group: HostReductionPrefix + "40"},
		{Subject: LeasePrefix + "nod_a", Group: HostReductionPrefix + "50"}, {Subject: LeasePrefix + "nod_b", Group: HostReductionPrefix + "41"}}
	rows, path := r.rows("")
	if got := rowsText(rows); got != "laptop@10.87.0.50/fd00::32" {
		t.Errorf("the rows: %s", got)
	}
	var ranges []string
	for _, h := range path.GetNoCertHosts() {
		ranges = append(ranges, fmt.Sprintf("%d-%d", h.GetFirst(), h.GetLast()))
	}
	if got := strings.Join(ranges, " "); got != "16-18 30-30 40-41" {
		t.Errorf("no_cert_hosts: %s", got)
	}
	closed := func(what string) {
		t.Helper()
		_, path := r.rows("")
		if h := path.GetNoCertHosts(); len(h) != 1 || h[0].GetFirst() != 0 || h[0].GetLast() != math.MaxUint32 {
			t.Errorf("%s: no_cert_hosts %v, want each host number", what, h)
		}
	}
	r.data.Reductions = []Reduction{{Subject: LeasePrefix + "nod_a"}}
	closed("a reduction of the whole lease")
	r.data.Reductions = []Reduction{{Subject: "dev_unknown"}}
	closed("a reduced device without addresses")
}

// TestIdentityRowsOneEach: two hosts of the model with one address (a broken state) give one row with only the
// address, never two rows.
func TestIdentityRowsOneEach(t *testing.T) {
	r := newRowsNet()
	r.device("dev_a", "a", "", 30, "dev")
	r.device("dev_b", "b", "", 31, "dev")
	r.model.Hosts[1].IP4 = addr4(30)
	r.data.Unmanaged["dev_a"], r.data.Unmanaged["dev_b"] = true, true
	rows, _ := r.rows("")
	seen := map[string]int{}
	for _, c := range rows {
		for _, a := range []string{c.GetIp4(), c.GetIp6()} {
			if a != "" {
				seen[a]++
			}
		}
		if c.GetIp4() == "10.87.0.30" && c.GetCertName() != "" {
			t.Errorf("a full row for the address of two hosts: %v", c)
		}
	}
	for a, n := range seen {
		if n > 1 {
			t.Errorf("%d rows for %s: %s", n, a, rowsText(rows))
		}
	}
	if seen["10.87.0.30"] != 1 {
		t.Errorf("no row for the address of two hosts: %s", rowsText(rows))
	}
}

// TestIdentityCertPath (plan 77 §3.1): the audience (without u: and mg:, without a rule with a CIDR), the groups and the
// certificate names of the rules without a CIDR, any, the login of own and the zone.
func TestIdentityCertPath(t *testing.T) {
	r := newRowsNet()
	r.hc.Firewall.Inbound = append(r.hc.Firewall.Inbound, policy.FirewallRule{Port: "443", Proto: "tcp", Host: "any",
		LocalCIDR: "10.0.0.0/8"}, policy.FirewallRule{Port: "443", Proto: "tcp", Group: "lan", CIDR: "10.0.0.0/8"})
	p := r.data.IdentityCertPath(r.hc, "carol")
	if strings.Join(p.GetAudience(), ",") != "dev" || strings.Join(p.GetAdmitGroups(), ",") != "dev,u:carol" ||
		strings.Join(p.GetAdmitHosts(), ",") != "kiosk.home.internal" || p.GetAdmitAny() || p.GetOnlyLogin() != "carol" ||
		p.GetZone() != "home.internal" {
		t.Errorf("the path of the certificate: %v", p)
	}
	r.hc.Firewall.Inbound = append(r.hc.Firewall.Inbound, policy.FirewallRule{Port: "443", Proto: "tcp", Host: "any"})
	if !r.data.IdentityCertPath(r.hc, "").GetAdmitAny() {
		t.Error("a rule to any: no admit_any")
	}
}

// TestIdentityModeOf (plan 77 §4.3): the mode certificate only with the gate, after the warm-up (the time of the
// state) and with the capability; a strict service always has the table.
func TestIdentityModeOf(t *testing.T) {
	for _, c := range []struct {
		gate            bool
		from, now       int64
		capable, strict bool
		mode, reason    string
	}{
		{true, 100, 100, true, false, IdentityModeCertificate, ""},
		{false, 100, 200, true, false, IdentityModeTable, ModeReasonGate},
		{true, 100, 99, true, false, IdentityModeTable, ModeReasonWarmUp},
		{true, 0, 99, true, false, IdentityModeTable, ModeReasonWarmUp},
		{true, 100, 200, false, false, IdentityModeTable, ModeReasonCapability},
		{true, 100, 200, true, true, IdentityModeStrict, ""},
		{false, 0, 0, false, true, IdentityModeStrict, ""},
	} {
		if m, r := IdentityModeOf(c.gate, c.from, c.now, c.capable, c.strict); m != c.mode || r != c.reason {
			t.Errorf("%+v: %s %s", c, m, r)
		}
	}
}

// TestIdentityListEpoch (plan 77 §4.3, §4.4, ADR-0104 item 5): over the limit, the epoch entry of a group replaces the
// rows of the reductions of the group before its start, and the path has the entry; a later reduction of the group and
// a reduction of the whole subject keep their rows; at or under the limit (and without a limit) no entry is used.
// Still over the limit, EpochGroups has the groups of the audience with reductions that no entry replaces, the most
// first.
func TestIdentityListEpoch(t *testing.T) {
	r := newRowsNet()
	r.hc.Firewall.Inbound = append(r.hc.Firewall.Inbound, policy.FirewallRule{Port: "443", Proto: "tcp", Group: "ops"})
	for i := range 8 {
		id := fmt.Sprintf("dev_%d", i)
		r.device(id, fmt.Sprintf("d%d", i), "alice", 50+i, "dev", "ops")
		switch {
		case i < 6:
			r.data.Reductions = append(r.data.Reductions, Reduction{Subject: id, Group: "dev", SinceMs: 100})
		case i == 6: // a later reduction of the group (after the start of the epoch)
			r.data.Reductions = append(r.data.Reductions, Reduction{Subject: id, Group: "dev", SinceMs: 200})
		default: // the whole subject
			r.data.Reductions = append(r.data.Reductions, Reduction{Subject: id, SinceMs: 100})
		}
	}
	r.data.Reductions = append(r.data.Reductions, Reduction{Subject: "dev_0", Group: "ops", SinceMs: 100},
		Reduction{Subject: "dev_1", Group: "ops", SinceMs: 100}, Reduction{Subject: "dev_2", Group: "other", SinceMs: 1})
	slices.SortFunc(r.data.Reductions, func(a, b Reduction) int {
		return strings.Compare(a.Subject+"/"+a.Group, b.Subject+"/"+b.Group)
	})
	list := func() *IdentityList { return r.data.IdentityList(r.model, r.hc, "svc_self", "") }
	names := func(l *IdentityList) string {
		var out []string
		for _, c := range l.Rows {
			out = append(out, c.GetName())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}

	// No entry: 8 rows; over the limit the groups for a new epoch (dev: 7 reductions, ops: 2; other is not in the
	// audience).
	r.data.Limit = 3
	if l := list(); len(l.Rows) != 8 || strings.Join(l.EpochGroups, ",") != "dev,ops" || len(l.Path.GetEpochs()) != 0 {
		t.Errorf("without an entry: %s, %v, %v", names(l), l.EpochGroups, l.Path.GetEpochs())
	}
	r.data.Epochs = map[string]IdentityEpoch{"dev": {Group: "dev", Epoch: 7, StartedMs: 200}}
	// The entry: the rows of d2 to d5 go (d0 and d1 keep the reduction of ops); d6 (a later reduction) and d7 (the
	// whole subject) stay.
	r.data.Limit = 4
	l := list()
	if got := names(l); got != "d0 d1 d6 d7" {
		t.Errorf("with the entry: %s", got)
	}
	if e := l.Path.GetEpochs(); len(e) != 1 || e[0].GetGroup() != "dev" || e[0].GetEpoch() != 7 || l.EpochGroups != nil {
		t.Errorf("the path: %v, the groups %v", e, l.EpochGroups)
	}
	// Still over the limit: the entry stays in the path; the groups of the reductions that no entry replaces.
	r.data.Limit = 3
	if l = list(); len(l.Rows) != 4 || len(l.Path.GetEpochs()) != 1 || strings.Join(l.EpochGroups, ",") != "ops,dev" {
		t.Errorf("over the limit with the entry: %s, %v, %v", names(l), l.Path.GetEpochs(), l.EpochGroups)
	}
	// At the limit, and without a limit: no entry.
	for _, limit := range []int{8, 0} {
		r.data.Limit = limit
		if l = list(); len(l.Rows) != 8 || len(l.Path.GetEpochs()) != 0 || l.EpochGroups != nil {
			t.Errorf("the limit %d: %s, %v, %v", limit, names(l), l.Path.GetEpochs(), l.EpochGroups)
		}
	}
}

package policy

import (
	"bytes"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

const apiPort = 4242

// homeModel is the model of the golden tests.
func homeModel() *Model {
	return &Model{APIPort: apiPort, Hosts: []Host{
		{ID: "nod_1", CertName: "n1.home.internal", Groups: []string{GroupMember}, Operational: true, Server: true},
		{ID: "dev_laptop", Device: "laptop", CertName: "laptop.alice.home.internal", Operational: true,
			Groups: []string{"developers", "u:alice", GroupMember}},
		{ID: "dev_nas", Device: "nas", CertName: "nas.home.internal", Operational: true, StrictOutbound: true,
			Groups: []string{"storage", GroupMember}},
		{ID: "dev_db", Device: "db", CertName: "db.home.internal", Operational: true, Groups: []string{"db", GroupMember}},
		{ID: "dev_stage", Device: "stage-1", CertName: "stage-1.home.internal", Operational: true,
			Groups: []string{"staging", GroupMember}},
		{ID: "dev_ops", Device: "ops-pc", CertName: "ops-pc.bob.home.internal", Operational: true,
			Groups: []string{"ops", "u:bob", GroupMember}},
		{ID: "dev_kiosk", Device: "kiosk"}, // quarantined: only the bootstrap certificate
	}}
}

func render(out *Output) []byte {
	var b bytes.Buffer
	ids := make([]string, 0, len(out.Hosts))
	for id := range out.Hosts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "## %s\n%s\n", id, out.Hosts[id].YAML())
	}
	for _, w := range out.Warnings {
		fmt.Fprintf(&b, "## warning: %s\n", w)
	}
	return b.Bytes()
}

// TestGolden compiles each testdata/*.mgpolicy with homeModel and compares with the .golden file.
// After an intended change: go test ./internal/policy -run TestGolden -update (and a new compiler version).
func TestGolden(t *testing.T) {
	files, err := filepath.Glob("testdata/*.mgpolicy")
	if err != nil || len(files) == 0 {
		t.Fatalf("no policies: %v", err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			p, err := Parse(string(text))
			if err != nil {
				t.Fatal(err)
			}
			out, err := Compile(p, homeModel())
			if err != nil {
				t.Fatal(err)
			}
			got := render(out)
			golden := strings.TrimSuffix(file, ".mgpolicy") + ".golden"
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s:\n%s", golden, got)
			}
		})
	}
}

// TestEffectsSummaryUser: the review names a user as the policy does (user:alice), not as the per-user group of the
// certificate (group:u:alice). The effects hash keeps the group: it is the same on all releases.
func TestEffectsSummaryUser(t *testing.T) {
	m := homeModel()
	compile := func(text string) *Output {
		p, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Compile(p, m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	old := compile("allow from group:ops to group:db tcp/5432\n")
	e := Diff(m, old, m, compile("allow from group:ops to group:db tcp/5432\nallow from user:alice to device:nas tcp/22\n"))
	if s := e.Summary(); len(s) != 1 || s[0] != "user:alice gets tcp/22 on 1 host" {
		t.Errorf("summary %q", s)
	}
	if len(e.Added) != 1 || e.Added[0].Principal != "group:u:alice" {
		t.Errorf("added %+v: the principal of the hash must stay group:u:alice", e.Added)
	}
	if got := e.Added[0].String(); got != "dev_nas accepts user:alice tcp/22" {
		t.Errorf("grant %q", got)
	}
}

func TestEffects(t *testing.T) {
	m := homeModel()
	compile := func(text string, m *Model) *Output {
		p, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Compile(p, m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	old := compile("allow from group:ops to group:db tcp/5432\n", m)
	if e := Diff(m, old, m, old); !e.Empty() {
		t.Errorf("diff of a policy with itself: %+v", e)
	}
	nw := compile("allow from group:ops to group:db tcp/5432\nallow from group:developers to any tcp/22\n", m)
	e := Diff(m, old, m, nw)
	if len(e.Added) != 6 || len(e.Removed) != 0 || len(e.Certs) != 0 {
		t.Errorf("effects %+v", e)
	}
	if s := e.Summary(); len(s) != 1 || s[0] != "group:developers gets tcp/22 on 6 hosts" {
		t.Errorf("summary %q", s)
	}
	// The 6 hosts with a new inbound rule change. nas (strict outbound) gets no new outbound rule: it is not a
	// developer.
	if len(e.Hosts) != 6 {
		t.Errorf("changed hosts %v", e.Hosts)
	}
	// A membership change is a certificate change, also without a firewall change.
	m2 := homeModel()
	m2.Hosts[3].Groups = append(m2.Hosts[3].Groups, "staging")
	e2 := Diff(m, old, m2, compile("allow from group:ops to group:db tcp/5432\n", m2))
	if len(e2.Certs) != 1 || e2.Certs[0] != "dev_db" || e2.Hash() == Diff(m, old, m, old).Hash() {
		t.Errorf("membership change: %+v", e2)
	}
	if e.Hash() == e2.Hash() {
		t.Error("different effects with the same hash")
	}
}

func TestModelErrors(t *testing.T) {
	cases := map[string]func(m *Model){
		"no API port":            func(m *Model) { m.APIPort = 0 },
		"ID twice":               func(m *Model) { m.Hosts[1].ID = m.Hosts[2].ID },
		"device name twice":      func(m *Model) { m.Hosts[1].Device = m.Hosts[2].Device },
		"cert name twice":        func(m *Model) { m.Hosts[1].CertName = m.Hosts[2].CertName },
		"without mg:member":      func(m *Model) { m.Hosts[1].Groups = []string{"developers"} },
		"bootstrap group":        func(m *Model) { m.Hosts[1].Groups = append(m.Hosts[1].Groups, GroupBootstrap) },
		"server not operational": func(m *Model) { m.Hosts[0].Operational = false },
	}
	p, _ := Parse("")
	for name, edit := range cases {
		m := homeModel()
		edit(m)
		if _, err := Compile(p, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// --- Property tests ---

// cert is the certificate that a host shows to its peers.
type cert struct {
	name   string
	groups []string
}

func certOf(h *Host) cert {
	if h.Operational {
		return cert{h.CertName, h.Groups}
	}
	return cert{h.ID, []string{GroupBootstrap}} // the bootstrap certificate has the device ID as its name
}

type probe struct {
	proto string
	port  int // 0 for icmp
}

var probes = []probe{{ProtoTCP, 22}, {ProtoTCP, 443}, {ProtoTCP, 8080}, {ProtoUDP, 53}, {ProtoICMP, 0}, {ProtoTCP, apiPort}}

func portMatches(rule FirewallRule, pr probe) bool {
	if rule.Proto != ProtoAny && rule.Proto != pr.proto {
		return false
	}
	if rule.Port == "any" || rule.Port == "" {
		return true
	}
	a, b, isRange := strings.Cut(rule.Port, "-")
	from, _ := strconv.Atoi(a)
	to := from
	if isRange {
		to, _ = strconv.Atoi(b)
	}
	return pr.port >= from && pr.port <= to
}

// nebulaAllows is the Nebula match of one rule list (plans/17: host and group are alternatives).
func nebulaAllows(rules []FirewallRule, c cert, pr probe) bool {
	for _, r := range rules {
		if (r.Host == "any" || (r.Host != "" && r.Host == c.name) || (r.Group != "" && slices.Contains(c.groups, r.Group))) &&
			portMatches(r, pr) {
			return true
		}
	}
	return false
}

// specAllows is the meaning of the policy (plans/17) and the invariants (plans/08 G7), without the compiler.
func specAllows(p *Policy, m *Model, src, dst *Host, pr probe) bool {
	if dst.Server && pr == (probe{ProtoTCP, int(m.APIPort)}) {
		return true
	}
	if !src.Operational || !dst.Operational {
		return false
	}
	for _, r := range p.Rules {
		if !matchesAny(r.To, dst) {
			continue
		}
		srcOK := false
		for _, s := range r.From {
			switch s.Kind {
			case KindAny:
				srcOK = srcOK || slices.Contains(src.Groups, GroupMember)
			case KindGroup:
				srcOK = srcOK || slices.Contains(src.Groups, s.Name)
			case KindUser:
				srcOK = srcOK || slices.Contains(src.Groups, "u:"+s.Name)
			case KindDevice:
				srcOK = srcOK || src.Device == s.Name
			case KindNode:
				srcOK = srcOK || (src.Server && src.Node == s.Name)
			}
		}
		if !srcOK {
			continue
		}
		for _, port := range r.Ports {
			switch {
			case port.Proto == ProtoAny, port.Proto == ProtoICMP && pr.proto == ProtoICMP:
				return true
			case port.Proto == pr.proto && pr.port >= int(port.From) && pr.port <= int(port.To):
				return true
			}
		}
	}
	return false
}

var (
	groupPool = []string{"a", "b", "c"}
	userPool  = []string{"alice", "bob"}
)

func randomModel(r *rand.Rand) *Model {
	m := &Model{APIPort: apiPort}
	n := 1 + r.IntN(10)
	for i := range n {
		h := Host{ID: fmt.Sprintf("h%02d", i), Operational: r.IntN(4) != 0, StrictOutbound: r.IntN(3) == 0}
		if i == 0 || r.IntN(5) == 0 {
			h.Server, h.Operational, h.Node = true, true, fmt.Sprintf("n%d", i)
		} else {
			h.Device = fmt.Sprintf("d%d", i)
		}
		if h.Operational {
			h.CertName = h.ID + ".home.internal"
			h.Groups = []string{GroupMember}
			for _, g := range groupPool {
				if r.IntN(2) == 0 {
					h.Groups = append(h.Groups, g)
				}
			}
			if h.Device != "" {
				h.Groups = append(h.Groups, "u:"+userPool[r.IntN(len(userPool))])
			}
		}
		m.Hosts = append(m.Hosts, h)
	}
	return m
}

func randomSelector(r *rand.Rand) string {
	switch r.IntN(6) {
	case 0:
		return "any"
	case 4:
		return fmt.Sprintf("node:n%d", r.IntN(11)) // also names of devices and of no host
	case 5:
		return fmt.Sprintf("device:n%d", r.IntN(11)) // a device selector never matches a node
	case 1, 2:
		return "group:" + append(groupPool, "zz")[r.IntN(len(groupPool)+1)]
	case 3:
		return "user:" + userPool[r.IntN(len(userPool))]
	}
	return fmt.Sprintf("device:d%d", r.IntN(11))
}

func randomPolicy(r *rand.Rand) string {
	ports := []string{"any", "icmp", "tcp/22", "tcp/20-30", "tcp/443,8080", "udp/53", "tcp/1-100,udp/53,icmp"}
	var b strings.Builder
	for range r.IntN(6) {
		from := []string{randomSelector(r)}
		if r.IntN(3) == 0 {
			from = append(from, randomSelector(r))
		}
		fmt.Fprintf(&b, "allow from %s to %s %s\n", strings.Join(from, ","), randomSelector(r), ports[r.IntN(len(ports))])
	}
	return b.String()
}

func TestProperties(t *testing.T) {
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 1))
		m := randomModel(r)
		text := randomPolicy(r)
		p, err := Parse(text)
		if err != nil {
			t.Fatalf("seed %d: %v\n%s", seed, err, text)
		}
		out, err := Compile(p, m)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		fail := func(format string, args ...any) {
			t.Fatalf("seed %d: %s\npolicy:\n%smodel: %+v", seed, fmt.Sprintf(format, args...), text, m.Hosts)
		}
		for i := range m.Hosts {
			h := &m.Hosts[i]
			hc := out.Hosts[h.ID]
			if !hc.PKI.DisconnectInvalid {
				fail("%s: disconnect_invalid is off", h.ID)
			}
			for _, rule := range hc.Firewall.Inbound {
				if rule.Host == "any" || rule.Group == "any" || (rule.Host == "") == (rule.Group == "") {
					fail("%s: inbound rule %v", h.ID, rule)
				}
				if rule.Group == GroupBootstrap && !(h.Server && rule.Port == strconv.Itoa(apiPort) && rule.Proto == ProtoTCP) {
					fail("%s: mg:bootstrap gets %v", h.ID, rule)
				}
			}
			// The compiled firewall allows exactly what the policy and the invariants allow.
			for j := range m.Hosts {
				src := &m.Hosts[j]
				if src.ID == h.ID {
					continue
				}
				for _, pr := range probes {
					got := nebulaAllows(hc.Firewall.Inbound, certOf(src), pr)
					if want := specAllows(p, m, src, h, pr); got != want {
						fail("%s -> %s %v: firewall %v, policy %v", src.ID, h.ID, pr, got, want)
					}
					// Strict outbound of src allows exactly what h accepts from src.
					if src.StrictOutbound {
						if out := nebulaAllows(out.Hosts[src.ID].Firewall.Outbound, certOf(h), pr); out != got {
							fail("strict outbound %s -> %s %v: %v, inbound %v", src.ID, h.ID, pr, out, got)
						}
					}
				}
			}
		}
		// Determinism: the same input in another order gives the same bytes; the diff with itself is empty.
		m2 := &Model{APIPort: m.APIPort, Hosts: slices.Clone(m.Hosts)}
		r.Shuffle(len(m2.Hosts), func(i, j int) { m2.Hosts[i], m2.Hosts[j] = m2.Hosts[j], m2.Hosts[i] })
		for i := range m2.Hosts {
			g := slices.Clone(m2.Hosts[i].Groups)
			r.Shuffle(len(g), func(a, b int) { g[a], g[b] = g[b], g[a] })
			m2.Hosts[i].Groups = g
		}
		lines := strings.Split(strings.TrimSpace(text), "\n")
		r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
		p2, err := Parse(strings.Join(lines, "\n"))
		if err != nil {
			t.Fatal(err)
		}
		out2, err := Compile(p2, m2)
		if err != nil {
			t.Fatal(err)
		}
		for id, hc := range out.Hosts {
			if !bytes.Equal(hc.YAML(), out2.Hosts[id].YAML()) {
				fail("%s: output depends on the order of the input", id)
			}
		}
		if e := Diff(m, out, m2, out2); !e.Empty() {
			fail("diff of the same input: %+v", e)
		}
	}
}

// TestAdmits: the hosts that a host can reach (the zone view, plans/21).
func TestAdmits(t *testing.T) {
	m := homeModel()
	p, err := Parse("allow from group:ops to group:db tcp/5432\nallow from user:alice to device:nas tcp/445\n")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(p, m)
	if err != nil {
		t.Fatal(err)
	}
	host := map[string]Host{}
	for _, h := range m.Hosts {
		host[h.ID] = h
	}
	for _, c := range []struct {
		target, from string
		want         bool
	}{
		{"dev_db", "dev_ops", true},
		{"dev_db", "dev_laptop", false},
		{"dev_nas", "dev_laptop", true},
		{"dev_nas", "dev_ops", false},
		{"nod_1", "dev_laptop", true}, // the API of the node: each member
		{"nod_1", "dev_kiosk", false}, // only the bootstrap certificate: not a member
		{"dev_laptop", "dev_ops", false},
	} {
		if got := out.Hosts[c.target].Admits(host[c.from]); got != c.want {
			t.Errorf("%s admits %s: %v, want %v", c.target, c.from, got, c.want)
		}
	}
}

// TestExplain: "can A reach B on proto/port?" with the rules and the policy lines (plans/22).
func TestExplain(t *testing.T) {
	m := homeModel()
	p, err := Parse("allow from group:ops to group:db tcp/5432\n# comment\nallow from user:alice to device:nas tcp/440-450\n" +
		"allow from any to device:db icmp\n")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(p, m)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from, to, proto string
		port            int
		allowed         bool
		lines           string
		reason          string
	}{
		{"dev_ops", "dev_db", "tcp", 5432, true, "[1]", "allowed"},
		{"dev_ops", "dev_db", "tcp", 22, false, "[]", "default deny"},
		{"dev_laptop", "dev_db", "tcp", 5432, false, "[]", "default deny"},
		{"dev_laptop", "dev_nas", "tcp", 445, true, "[3]", "allowed"},
		{"dev_laptop", "dev_nas", "udp", 445, false, "[]", "default deny"},
		{"dev_laptop", "dev_db", "icmp", 0, true, "[4]", "allowed"},
		{"dev_laptop", "nod_1", "tcp", apiPort, true, "[]", "allowed"}, // the invariant of the API
		{"dev_kiosk", "dev_db", "icmp", 0, false, "[]", "bootstrap certificate"},
		{"dev_kiosk", "nod_1", "tcp", apiPort, true, "[]", "allowed"},
		{"dev_ops", "dev_kiosk", "icmp", 0, false, "[]", "bootstrap certificate"},
		{"dev_ops", "dev_nope", "icmp", 0, false, "[]", "unknown host"},
	} {
		e := Explain(p, m, out, c.from, c.to, c.proto, c.port)
		if e.Allowed != c.allowed || fmt.Sprint(e.Lines) != c.lines || !strings.Contains(e.Reason, c.reason) {
			t.Errorf("%s -> %s %s/%d: allowed %v lines %v reason %q; want %v %s %q", c.from, c.to, c.proto, c.port,
				e.Allowed, e.Lines, e.Reason, c.allowed, c.lines, c.reason)
		}
	}
	// nas has strict outbound rules: it answers only what its peers admit from it.
	if e := Explain(p, m, out, "dev_nas", "dev_laptop", "tcp", 22); e.Allowed {
		t.Errorf("nas -> laptop: %+v", e)
	}
}

// TestNodeSelector (question 116): node:<name> selects a server node as destination and as source, and never a
// device; Check knows the node names.
func TestNodeSelector(t *testing.T) {
	m := homeModel()
	m.Hosts[0].Node = "n1"
	p, err := Parse("allow from user:alice to node:n1 tcp/443\nallow from node:n1 to device:db tcp/5432\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(Names{Users: map[string]bool{"alice": true}, Devices: map[string]bool{"db": true}}); err == nil ||
		!strings.Contains(err.Error(), "node:n1 does not exist") {
		t.Errorf("check without the node: %v", err)
	}
	if err := p.Check(Names{Users: map[string]bool{"alice": true}, Devices: map[string]bool{"db": true},
		Nodes: map[string]bool{"n1": true}}); err != nil {
		t.Errorf("check: %v", err)
	}
	out, err := Compile(p, m)
	if err != nil {
		t.Fatal(err)
	}
	want := FirewallRule{Port: "443", Proto: ProtoTCP, Group: "u:alice"}
	if !slices.Contains(out.Hosts["nod_1"].Firewall.Inbound, want) {
		t.Errorf("node inbound: %v", out.Hosts["nod_1"].Firewall.Inbound)
	}
	for id, hc := range out.Hosts {
		if id != "nod_1" && slices.Contains(hc.Firewall.Inbound, want) {
			t.Errorf("%s got the rule of the node", id)
		}
	}
	if !slices.Contains(out.Hosts["dev_db"].Firewall.Inbound, FirewallRule{Port: "5432", Proto: ProtoTCP, Host: "n1.home.internal"}) {
		t.Errorf("db inbound: %v", out.Hosts["dev_db"].Firewall.Inbound)
	}
	// A node that is not active: the rule does not apply, with a warning.
	m.Hosts[0].Node = "other"
	if out, err = Compile(p, m); err != nil || !slices.ContainsFunc(out.Warnings, func(w string) bool {
		return strings.Contains(w, "server node n1 is not active")
	}) {
		t.Errorf("warnings %v, %v", out.Warnings, err)
	}
	if _, err := Parse("allow from any to node:N1 icmp\n"); err == nil {
		t.Error("node:N1 parsed")
	}
}

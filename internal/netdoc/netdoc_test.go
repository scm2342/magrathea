package netdoc

import (
	"bytes"
	"strings"
	"testing"
)

// example is the example of plan 43 §3.1, with more types.
const example = `# the network of home (a comment: not in the hash)
version: 1
network: home
policy: |
  allow group:admins -> any : tcp/22
  allow group:developers -> group:servers : tcp/443
groups:
  admins: {}
  developers:
    description: the developers
  servers: {}
  staff: {idp: corp, idpValue: staff}
memberships:
  developers: [bob, alice]
  admins: [alice]
profiles:
  server:
    groups: [servers]
    flags: [relay]
    approvalMode: auto
    outageBudget: 60m
    idle: 720h
dns:
  records:
    - {name: gitlab, type: A, value: 10.42.0.5, ttl: 300}
    - {name: ci, type: CNAME, value: gitlab.home.internal, ttl: 60}
routes:
  office:
    cidrs: [192.168.10.0/24, fd10::/64]
    gateways: [{device: gw2, weight: 1}, {node: n1, weight: 2}]
exits:
  nodes:
    exit1: {device: exit1}
  offers:
    - {group: home, mode: optional, exitNodes: [exit1]}
settings:
  network:
    dns.mode: {value: '"split"'}
  groups:
    home:
      dns.servers: {value: '["1.1.1.1","9.9.9.9"]', rule: locked, priority: 10}
nodes:
  n1: {groups: [servers], relay: true}
idps:
  corp:
    issuer: https://id.example.com
    clients:
      browser: {id: magrathea-cli, auth: none}
      web: {id: magrathea-web, auth: secret, secret: {ref: idp/corp/web}}
    settings: {browserMaxAge: -1ms, refreshInterval: 1h}
identityRules: |
  user.groups.exists(g, g == "staff")
options:
  auditRetention: 365d
  presence: true
  pathReports: {enabled: true, history: 168h}
  idle: {user: 30d, service: 0s, confirmUser: 180d, confirmService: 0s}
k8sClusters:
  prod:
    issuer: https://kubernetes.default.svc
    jwks: '{"keys":[]}'
    audience: magrathea:net_1
    profile: server
    operator: magrathea-system/magrathea-operator
    maxServices: 20
    zoneNames: [wiki, git]
    namespaces:
      tools: {groups: [servers], shortNames: [gitlab*], identity: [gitlab*], identityStrict: [gitlab-db, gitlab]}
      "*": {}
wireguard:
  ranges: {ipv4: 10.99.0.0/16}
  maxLifetime: 720h
  peersPerUser: 3
  bridges:
    home: {device: gw2, endpoint: "vpn.example.org:51820"}
  offers:
    - {group: home, bridges: [home], approval: admin, groups: inherit}
services:
  gate: profiles
  services:
    gitlab: {hosts: [web2, web1], ports: [443, 22], groups: [servers], zoneNames: [git], identity: true,
      identityStrict: true}
  offers:
    - {profile: server, groups: [servers], max: 3, approval: admin, zoneNames: ["web*", api]}
    - {group: home, own: true, max: 2, lifetime: 480m, approval: none}
`

func TestParseWriteRoundTrip(t *testing.T) {
	d, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if d.Network != "home" || len(d.Groups) != 4 || d.Groups["staff"].Idp != "corp" || *d.Options.AuditRetention != 365*24*3600_000 || d.Options.DebugAllowed != nil {
		t.Fatalf("parsed: %+v", d)
	}
	out, err := Write(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"memberships:\n  admins:\n    - alice\n  developers:\n    - alice\n    - bob\n",
		"outageBudget: 1h\n", "idle: 30d\n", "auditRetention: 365d\n", "browserMaxAge: -1ms\n",
		"policy: |\n  allow group:admins", "  - name: ci\n",
		// A cluster: the defaults left out, the lists sorted, the namespace * quoted.
		"    maxServices: 20\n    zoneNames:\n      - git\n      - wiki\n    namespaces:\n      '*': {}\n      tools:\n",
		"        identity:\n          - gitlab*\n        identityStrict:\n          - gitlab\n          - gitlab-db\n",
		// WireGuard: the defaults (peersPerUser 3, approval admin) left out.
		"wireguard:\n  ranges:\n    ipv4: 10.99.0.0/16\n  maxLifetime: 30d\n  bridges:\n    home:\n      device: gw2\n" +
			"      endpoint: vpn.example.org:51820\n  offers:\n    - group: home\n      bridges:\n        - home\n" +
			"      groups: inherit\n",
		// Services: the lists sorted (the ports as numbers), the offers by profile, then group; approval admin left
		// out.
		"services:\n  gate: profiles\n  services:\n    gitlab:\n      hosts:\n        - web1\n        - web2\n" +
			"      ports:\n        - 22\n        - 443\n      groups:\n        - servers\n      zoneNames:\n" +
			"        - git\n      identity: true\n      identityStrict: true\n  offers:\n    - group: home\n      own: true\n      max: 2\n      lifetime: 8h\n" +
			"      approval: none\n    - profile: server\n      groups:\n        - servers\n      max: 3\n" +
			"      zoneNames:\n        - api\n        - web*\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the canonical form has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "operator:") {
		t.Errorf("the default operator in the canonical form:\n%s", out)
	}
	if strings.Contains(string(out), "#") {
		t.Errorf("a comment in the canonical form:\n%s", out)
	}
	// The order of the types: version, network, then the order of Types.
	last := -1
	for _, k := range append([]string{"version", "network"}, Types...) {
		i := bytes.Index(out, []byte("\n"+k+":"))
		if k == "version" {
			i = bytes.Index(out, []byte(k+":"))
		}
		if i < 0 {
			continue
		}
		if i < last {
			t.Errorf("%s is not in the order of the types", k)
		}
		last = i
	}
	// The round trip: the canonical form reads and writes to the same bytes; the hash does not see the comments.
	d2, err := Parse(out)
	if err != nil {
		t.Fatalf("parse of the canonical form: %v\n%s", err, out)
	}
	out2, _ := Write(d2)
	if !bytes.Equal(out, out2) {
		t.Errorf("not the same bytes:\n%s\n---\n%s", out, out2)
	}
	h1, _ := Hash(d)
	h2, _ := Hash(d2)
	if h1 != h2 {
		t.Error("another hash after the round trip")
	}
	// A type that is not in the document stays nil; an empty type is present.
	e, err := Parse([]byte("version: 1\nnetwork: home\ngroups: {}\nmemberships:\n"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Groups == nil || len(e.Groups) != 0 || e.Memberships == nil || e.Profiles != nil || e.Policy != nil {
		t.Errorf("presence: %+v", e)
	}
}

func TestParseRefuses(t *testing.T) {
	for name, c := range map[string]struct{ doc, want string }{
		"unknown type":      {"version: 1\nnetwork: h\nfirewall: x\n", "unknown key"},
		"unknown field":     {"version: 1\nnetwork: h\ngroups:\n  a: {colour: red}\n", "colour"},
		"duplicate key":     {"version: 1\nnetwork: h\ngroups:\n  a: {}\n  a: {}\n", "again"},
		"duplicate type":    {"version: 1\nnetwork: h\npolicy: x\npolicy: y\n", "again"},
		"anchor":            {"version: 1\nnetwork: h\ngroups:\n  a: &x {}\n", "anchor"},
		"alias":             {"version: 1\nnetwork: h\ngroups:\n  a: &x {}\n  b: *x\n", "anchor"},
		"tag":               {"version: 1\nnetwork: h\npolicy: !!str x\n", "tag"},
		"merge":             {"version: 1\nnetwork: h\ngroups:\n  a:\n    <<: {description: x}\n", "merge"},
		"no version":        {"network: h\n", "no version"},
		"version 2":         {"version: 2\nnetwork: h\n", "version 2"},
		"version as text":   {"version: \"1\"\nnetwork: h\n", "number"},
		"no network":        {"version: 1\n", "network"},
		"two documents":     {"version: 1\nnetwork: h\n---\nversion: 1\n", "more than one"},
		"number duration":   {"version: 1\nnetwork: h\noptions: {auditRetention: 30}\n", "unit"},
		"bad duration":      {"version: 1\nnetwork: h\noptions: {auditRetention: 30w}\n", "unit"},
		"secret name":       {"version: 1\nnetwork: h\nidps:\n  c: {issuer: x, clients: {web: {id: a, auth: secret, secret: {ref: idp/d/web}}}}\n", "fixed name"},
		"gateway both":      {"version: 1\nnetwork: h\nroutes:\n  o: {cidrs: [10.0.0.0/8], gateways: [{device: a, node: b}]}\n", "exactly one"},
		"offer without":     {"version: 1\nnetwork: h\nexits:\n  offers: [{mode: optional}]\n", "exactly one"},
		"duplicate login":   {"version: 1\nnetwork: h\nmemberships:\n  a: [x, x]\n", "two times"},
		"not a mapping":     {"- a\n", "not a mapping"},
		"policy not a text": {"version: 1\nnetwork: h\npolicy: [a]\n", "text"},
		"cluster no keys":   {"version: 1\nnetwork: h\nk8sClusters:\n  p: {issuer: x, audience: magrathea:n, profile: k}\n", "needs"},
		"cluster dup name":  {"version: 1\nnetwork: h\nk8sClusters:\n  p: {issuer: x, jwks: y, audience: a, profile: k, zoneNames: [a, a]}\n", "two times"},
		"ns strict dup":     {"version: 1\nnetwork: h\nk8sClusters:\n  p: {issuer: x, jwks: y, audience: a, profile: k, namespaces: {n: {identityStrict: [a, a]}}}\n", "two times"},
		"cluster field":     {"version: 1\nnetwork: h\nk8sClusters:\n  p: {issuer: x, jwks: y, audience: a, profile: k, token: z}\n", "token"},
		"bridge both":       {"version: 1\nnetwork: h\nwireguard:\n  bridges: {b: {device: a, node: n, endpoint: x:1}}\n", "exactly one"},
		"bridge endpoint":   {"version: 1\nnetwork: h\nwireguard:\n  bridges: {b: {device: a}}\n", "endpoint"},
		"wg offer bridges":  {"version: 1\nnetwork: h\nwireguard:\n  offers: [{group: g, bridges: []}]\n", "at least one"},
		"wg offer dup":      {"version: 1\nnetwork: h\nwireguard:\n  offers: [{group: g, bridges: [a, a]}]\n", "two times"},
		"wg peers":          {"version: 1\nnetwork: h\nwireguard:\n  peers: {}\n", "peers"},
		"wg negative":       {"version: 1\nnetwork: h\nwireguard:\n  maxLifetime: -1ms\n", "maxLifetime"},
		"svc gate":          {"version: 1\nnetwork: h\nservices:\n  gate: on\n", "gate"},
		"svc no port":       {"version: 1\nnetwork: h\nservices:\n  services: {s: {hosts: [a], ports: []}}\n", "port"},
		"svc port zero":     {"version: 1\nnetwork: h\nservices:\n  services: {s: {hosts: [a], ports: [0]}}\n", "65535"},
		"svc port dup":      {"version: 1\nnetwork: h\nservices:\n  services: {s: {hosts: [a], ports: [80, 80]}}\n", "each one time"},
		"svc host dup":      {"version: 1\nnetwork: h\nservices:\n  services: {s: {hosts: [a, a], ports: [80]}}\n", "two times"},
		"svc field":         {"version: 1\nnetwork: h\nservices:\n  services: {s: {hosts: [a], ports: [80], source: device}}\n", "source"},
		"svc offer both":    {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, group: g, max: 1, own: true}]\n", "exactly one"},
		"svc offer max":     {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, groups: [a]}]\n", "max"},
		"svc offer target":  {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, max: 1}]\n", "at least one group"},
		"svc offer own":     {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, max: 1, own: true}]\n", "only for the offer of a group"},
		"svc offer life":    {"version: 1\nnetwork: h\nservices:\n  offers: [{group: g, max: 1, own: true}]\n", "needs a lifetime"},
		"svc offer names":   {"version: 1\nnetwork: h\nservices:\n  offers: [{group: g, max: 1, own: true, lifetime: 1h, zoneNames: [a]}]\n", "only for the offer of a profile"},
		"svc offer approve": {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, max: 1, groups: [a], approval: auto}]\n", "approval"},
		"svc offer dup":     {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, max: 1, groups: [a, a]}]\n", "two times"},
		"svc negative":      {"version: 1\nnetwork: h\nservices:\n  offers: [{profile: p, max: 1, groups: [a], lifetime: -1ms}]\n", "lifetime"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
	if _, err := Parse([]byte("version: 1\nnetwork: h\npolicy: \"\xff\"\n")); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("not UTF-8: %v", err)
	}
	if _, err := Parse(bytes.Repeat([]byte("#"), MaxSize+1)); err == nil {
		t.Error("a document above the limit")
	}
}

func TestDuration(t *testing.T) {
	for in, want := range map[string]string{"60m": "1h", "1440m": "1d", "90s": "90s", "1500ms": "1500ms", "0s": "0s",
		"-1ms": "-1ms", "48h": "2d", "7d": "7d"} {
		d, err := ParseDuration(in)
		if err != nil || d.String() != want {
			t.Errorf("%s: %v %v (want %s)", in, d, err, want)
		}
	}
	for _, bad := range []string{"", "1", "h", "1.5h", "1w", "99999999999999999d"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestTextRoundTrip: the texts (policy, identity rules) keep each byte: leading spaces, trailing spaces, no final line
// end, tabs, empty lines, a text that looks like YAML.
func TestTextRoundTrip(t *testing.T) {
	for _, s := range []string{"", "a", "a\n", "  indented\nsecond\n", "trailing  \n", "no end", "tab\there\n",
		"a\n\n\nb\n", "key: value\n- item\n", "\n\nleading empty lines\n", "ends with empty lines\n\n\n", "# not a comment\n",
		"unicode: ünïcödé ✓\n", "  "} {
		d := &Document{Version: 1, Network: "h", Policy: &s}
		out, err := Write(d)
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(out)
		if err != nil {
			t.Fatalf("%q: %v\n%s", s, err, out)
		}
		if *back.Policy != s {
			t.Errorf("%q came back as %q:\n%s", s, *back.Policy, out)
		}
	}
}

// FuzzNetworkDocument: a document that parses writes a canonical form that parses to the same canonical form (plan
// 43 §11). The server nodes parse the documents of proposers.
func FuzzNetworkDocument(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte("version: 1\nnetwork: h\ngroups: {}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Parse(b)
		if err != nil {
			return
		}
		out, err := Write(d)
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		d2, err := Parse(out)
		if err != nil {
			t.Fatalf("parse of the canonical form: %v\n%s", err, out)
		}
		out2, err := Write(d2)
		if err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("not the same canonical form: %v\n%s\n---\n%s", err, out, out2)
		}
	})
}

// TestUsesIdentityStrict: the key identityStrict of each kind needs the gate services/identity-cert.
func TestUsesIdentityStrict(t *testing.T) {
	for name, d := range map[string]*Document{
		"service": {Services: &Services{Services: map[string]Service{"s": {IdentityStrict: true}}}},
		"offer":   {Services: &Services{Offers: []ServiceOffer{{}, {IdentityStrict: true}}}},
		"class":   {Workloads: map[string]WorkloadClass{"c": {IdentityStrict: true}}},
		"namespace": {K8sClusters: map[string]K8sCluster{"k": {Namespaces: map[string]K8sNamespace{
			"n": {IdentityStrict: []string{"a"}}}}}},
	} {
		if !d.UsesIdentityStrict() {
			t.Errorf("%s: no identityStrict", name)
		}
	}
	d, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	d.Services, d.K8sClusters = nil, nil
	if d.UsesIdentityStrict() {
		t.Error("identityStrict in a document without the key")
	}
}

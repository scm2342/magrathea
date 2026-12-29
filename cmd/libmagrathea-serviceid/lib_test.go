//go:build cgo && linux

package main

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// testPolicy returns a policy of the test network in the mode TCP.
func testPolicy(t *testing.T, prefixes ...string) *policy {
	t.Helper()
	p := newPolicy()
	for _, f := range []func(*config) int{
		func(c *config) int { c.network = fingerprint(signed.TestNetwork); return codeOK },
		func(c *config) int { c.service = signedtest.Service; return codeOK },
		func(c *config) int { c.test = true; return codeOK },
	} {
		if p.s.set(f) != codeOK {
			t.Fatal("set")
		}
	}
	for _, s := range prefixes {
		p.s.cfg.prefixes = append(p.s.cfg.prefixes, netip.MustParsePrefix(s))
	}
	if p.s.setChain(signedtest.Chain()) != codeOK {
		t.Fatal("chain")
	}
	return p
}

// TestCases: each case of signedtest has its status code; a valid header gives the identity and its length.
func TestCases(t *testing.T) {
	p := testPolicy(t)
	for _, c := range signedtest.Cases(time.Now()) {
		id, used, _, code := p.read(c.Header, c.Remote, -1)
		want := codeOK
		if c.Reason != "" {
			want = reasonCodes[c.Reason]
		}
		if code != want {
			t.Errorf("%s: the code %d, not %d", c.Name, code, want)
			continue
		}
		if want == codeOK && (id == nil || used != len(c.Header) || id.Login != signedtest.Identity().Login) {
			t.Errorf("%s: %+v, %d bytes", c.Name, id, used)
		}
	}
}

// TestIdentityJSON (plan 74 step e, question 636): the JSON of an identity is the value of the TLV 0xE0, the form that
// both C libraries give: "v":1, the fields of the value, no addresses; a reader of the value parses it again.
func TestIdentityJSON(t *testing.T) {
	id := signedtest.Identity()
	id.Source, id.Destination = signedtest.Caller, signedtest.ServiceAddr
	b := identityJSON(id)
	got, err := serviceid.ParseValue(b, serviceid.Version)
	if err != nil || got.Login != id.Login || got.Service != id.Service || strings.Contains(string(b), "10.87.") {
		t.Fatalf("%s: %+v %v", b, got, err)
	}
}

// TestCut: each cut of a header asks for more bytes with the right length; data after the header stays.
func TestCut(t *testing.T) {
	p := testPolicy(t)
	h := signedtest.Valid(time.Now())
	for n := range len(h) {
		id, _, need, code := p.read(h[:n], signedtest.Src, -1)
		want := 16
		if n >= 16 {
			want = len(h)
		}
		if code != codeNeedMore || need != want || id != nil {
			t.Fatalf("%d bytes: the code %d, need %d", n, code, need)
		}
	}
	if _, used, _, code := p.read(append(h[:len(h):len(h)], "GET /"...), signedtest.Src, -1); code != codeOK ||
		used != len(h) {
		t.Fatalf("with data: the code %d, %d bytes", code, used)
	}
	if _, _, _, code := p.read([]byte("GET / HTTP/1.1"), signedtest.Src, -1); code != codeBadHeader {
		t.Fatalf("HTTP: the code %d", code)
	}
}

// TestReplay: through a permitted prefix, the same header a second time is replay.
func TestReplay(t *testing.T) {
	p := testPolicy(t, "192.0.2.0/24")
	h := signedtest.Valid(time.Now())
	nat := netip.MustParseAddrPort("192.0.2.7:1234")
	if _, _, _, code := p.read(h, nat, -1); code != codeOK {
		t.Fatalf("first: %d", code)
	}
	if _, _, _, code := p.read(h, nat, -1); code != reasonCodes[signed.ReasonReplay] {
		t.Fatalf("second: %d", code)
	}
	// A copy of the policy shares the replay cache.
	if _, _, _, code := (&policy{s: p.s}).read(h, nat, -1); code != reasonCodes[signed.ReasonReplay] {
		t.Fatalf("copy: %d", code)
	}
}

// TestDestinationStart (plan 71 §6a): the destination and the start of the policy have their status codes.
func TestDestinationStart(t *testing.T) {
	now := time.Now()
	h := signedtest.Valid(now)
	for want, f := range map[int]func(*config){
		codeOK: func(c *config) { c.dsts, c.start = []netip.AddrPort{signedtest.Dst}, now.Add(-2*time.Second) },
		reasonCodes[signed.ReasonWrongDestination]: func(c *config) { c.dsts = []netip.AddrPort{signedtest.Src} },
		reasonCodes[signed.ReasonBeforeStart]:      func(c *config) { c.start = now },
	} {
		p := testPolicy(t)
		f(&p.s.cfg)
		if _, _, _, code := p.read(h, signedtest.Src, -1); code != want {
			t.Errorf("the code %d, not %d", code, want)
		}
	}
}

// TestPolicy: an incomplete policy refuses each header; a policy in use refuses a change, but takes a valid chain.
func TestPolicy(t *testing.T) {
	if _, _, _, code := newPolicy().read(nil, netip.AddrPort{}, -1); code != codePolicy {
		t.Fatalf("incomplete: %d", code)
	}
	p := newPolicy()
	p.s.cfg = config{mode: modeTCP, network: fingerprint(signed.TestNetwork), service: signedtest.Service,
		chain: signedtest.Chain()}
	if _, code := p.s.complete(); code != reasonCodes[signed.ReasonWrongNetwork] {
		t.Fatalf("the test network without the test setting: %d", code)
	}
	p = testPolicy(t)
	if _, code := p.s.complete(); code != codeOK {
		t.Fatalf("complete: %d", code)
	}
	if code := p.s.set(func(c *config) int { c.service = "x"; return codeOK }); code != codePolicy {
		t.Fatalf("a change in use: %d", code)
	}
	if code := p.s.setChain([]byte("not base64!")); code != codeBadChain {
		t.Fatalf("a bad chain in use: %d", code)
	}
	if code := p.s.setChain(signedtest.Chain()); code != codeOK {
		t.Fatalf("a valid chain in use: %d", code)
	}
	if fingerprint("AB") != "" || fingerprint(strings.ToUpper(signed.TestNetwork)) != signed.TestNetwork {
		t.Fatal("fingerprint")
	}
}

// TestUnix: the mode UNIX reads a header without 0xE1 for the pinned network and the service, refuses a signed
// header, and (plan 74 step d, question 635) requires the uid of the sender: a policy without it is not complete, and
// a peer with another uid or without a known uid is refused.
func TestUnix(t *testing.T) {
	network := strings.Repeat("ab", 32)
	p := newPolicy()
	p.s.cfg = config{mode: modeUnix, network: network, service: "web.host1", sender: -1}
	src, dst := netip.MustParseAddrPort("10.87.0.5:5000"), netip.MustParseAddrPort("10.87.0.1:443")
	h := func(network, service string) []byte {
		b, err := serviceid.Header(src, dst, &serviceid.Identity{V: 1, Network: network, Service: service,
			Kind: serviceid.KindDevice, Device: "laptop", Login: "alice", Groups: []string{"staff"}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, _, _, code := p.read(h(network, "web.host1"), netip.AddrPort{}, 1000); code != codePolicy {
		t.Fatalf("without the uid of the sender: %d", code)
	}
	p = newPolicy()
	p.s.cfg = config{mode: modeUnix, network: network, service: "web.host1", sender: 1000}
	id, _, _, code := p.read(h(network, "web.host1"), netip.AddrPort{}, 1000)
	if code != codeOK || id.Login != "alice" || id.Source != src {
		t.Fatalf("valid: %d %+v", code, id)
	}
	for _, uid := range []int{999, -1} {
		if _, _, _, code := p.read(h(network, "web.host1"), netip.AddrPort{}, uid); code != codePeer {
			t.Fatalf("the peer uid %d: %d", uid, code)
		}
	}
	if _, _, _, code := p.read(h(strings.Repeat("cd", 32), "web.host1"), netip.AddrPort{}, 1000); code !=
		reasonCodes[signed.ReasonWrongNetwork] {
		t.Fatalf("another network: %d", code)
	}
	if _, _, _, code := p.read(h(network, "db.host1"), netip.AddrPort{}, 1000); code !=
		reasonCodes[signed.ReasonWrongService] {
		t.Fatalf("another service: %d", code)
	}
	if _, _, _, code := p.read(signedtest.Valid(time.Now()), netip.AddrPort{}, 1000); code != codeBadHeader {
		t.Fatalf("a signed header: %d", code)
	}
}

// TestDeps (plan 66 §9): the library in the process of a backend has no Nebula and no server code: only the standard
// library, protobuf and the packages of the signed header.
func TestDeps(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	cmd := exec.Command(gobin, "list", "-deps", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	allowed := []string{"google.golang.org/protobuf/", "github.com/scm2342/magrathea/gen/magrathea/sign/v1",
		"github.com/scm2342/magrathea/internal/sign", "github.com/scm2342/magrathea/internal/manifest",
		"github.com/scm2342/magrathea/pkg/serviceid", "github.com/scm2342/magrathea/cmd/libmagrathea-serviceid"}
	found := false
	for _, p := range strings.Fields(string(out)) {
		found = found || p == "github.com/scm2342/magrathea/pkg/serviceid/signed"
		first, _, _ := strings.Cut(p, "/")
		if !strings.Contains(first, ".") || strings.HasPrefix(p, "vendor/golang.org/x/") {
			continue // the standard library
		}
		ok := false
		for _, a := range allowed {
			ok = ok || p == a || strings.HasPrefix(p, strings.TrimSuffix(a, "/")+"/")
		}
		if !ok {
			t.Errorf("the dependency %s", p)
		}
	}
	if !found {
		t.Errorf("no pkg/serviceid/signed in: %s", out)
	}
}

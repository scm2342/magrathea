package signed_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

func verifier(t testing.TB, p signed.Policy) *signed.Verifier {
	t.Helper()
	v, err := signed.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func read(v *signed.Verifier, h []byte, remote netip.AddrPort) (*serviceid.Identity, error) {
	return v.ReadHeader(bytes.NewReader(h), remote)
}

// TestCases: the valid header gives the identity; each invalid header of signedtest gives its reason code, wraps
// serviceid.ErrHeader, and its error has no field of the value of 0xE0.
func TestCases(t *testing.T) {
	now := time.Now()
	reasons := map[signed.Reason]bool{}
	for _, c := range signedtest.Cases(now) {
		t.Run(c.Name, func(t *testing.T) {
			reasons[c.Reason] = true
			id, err := read(verifier(t, signedtest.Policy()), c.Header, c.Remote)
			if got := signed.ReasonOf(err); got != c.Reason {
				t.Fatalf("the reason %q (%v), want %q", got, err, c.Reason)
			}
			if c.Reason == "" {
				want := signedtest.Identity()
				want.Source, want.Destination = signedtest.Caller, signedtest.ServiceAddr
				if !reflect.DeepEqual(id, want) || !id.Attributable() {
					t.Fatalf("the identity %+v", id)
				}
				return
			}
			if id != nil || !errors.Is(err, serviceid.ErrHeader) {
				t.Fatalf("%+v, %v", id, err)
			}
			for _, s := range []string{"anna", "laptop", "mallory"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the error has a field of the value: %v", err)
				}
			}
		})
	}
	for _, r := range []signed.Reason{signed.ReasonBadHeader, signed.ReasonNoSignature, signed.ReasonBadSignature,
		signed.ReasonBadChain, signed.ReasonStatementExpired, signed.ReasonWrongNetwork, signed.ReasonWrongService,
		signed.ReasonClock, signed.ReasonSrcMismatch, signed.ReasonOldReader} {
		if !reasons[r] {
			t.Errorf("signedtest.Cases has no header with the reason %s", r)
		}
	}
}

// TestNoSignatureVersion1: a header without the TLV 0xE1 (a unix socket) is not valid on TCP. The same value with a
// valid signature is valid (plan 74 step c: one version on each transport).
func TestNoSignatureVersion1(t *testing.T) {
	id := signedtest.Identity()
	id.V = serviceid.Version
	h, err := serviceid.Header(signedtest.Caller, signedtest.ServiceAddr, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = read(verifier(t, signedtest.Policy()), h, signedtest.Src)
	if signed.ReasonOf(err) != signed.ReasonNoSignature {
		t.Fatalf("%v", err)
	}
	w := signedtest.Writer(time.Now())
	raw, _ := serviceid.ReadRaw(bytes.NewReader(h))
	proof, err := w.Proof(signed.NewBytes(time.Now(), signedtest.Src, signedtest.Dst, raw.Addresses, raw.Value,
		w.Statement))
	if err != nil {
		t.Fatal(err)
	}
	h = signedtest.Assemble(raw.Addresses, raw.Value, proof)
	if got, err := read(verifier(t, signedtest.Policy()), h, signedtest.Src); err != nil || got.V != serviceid.Version {
		t.Fatalf("%+v %v", got, err)
	}
}

// TestVersion2 (plan 74 step c): the signed value of a proxy of release 0.57 has the version 2. The reader of release
// 0.59 refuses it (bad-header), with the hint to update the proxy.
func TestVersion2(t *testing.T) {
	id := signedtest.Identity()
	id.V = 2
	h, err := serviceid.Header(signedtest.Caller, signedtest.ServiceAddr, &serviceid.Identity{V: serviceid.Version,
		Network: id.Network, Service: id.Service, Kind: serviceid.KindUnknown})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := serviceid.ReadRaw(bytes.NewReader(h))
	value := []byte(strings.Replace(string(raw.Value), `"v":1`, `"v":2`, 1))
	w := signedtest.Writer(time.Now())
	proof, err := w.Proof(signed.NewBytes(time.Now(), signedtest.Src, signedtest.Dst, raw.Addresses, value,
		w.Statement))
	if err != nil {
		t.Fatal(err)
	}
	got, err := read(verifier(t, signedtest.Policy()), signedtest.Assemble(raw.Addresses, value, proof), signedtest.Src)
	var e *signed.Error
	if !errors.As(err, &e) || e.Reason != signed.ReasonBadHeader || !strings.Contains(err.Error(), "0.57") {
		t.Fatalf("a value with the version 2: %+v %v", got, err)
	}
}

// TestClock: the time of the header may differ from the clock by 30 seconds in both directions, not more.
func TestClock(t *testing.T) {
	now := time.Unix(1767225600, 0)
	w := signedtest.Writer(now)
	for _, tc := range []struct {
		d    time.Duration
		want signed.Reason
	}{{-30 * time.Second, ""}, {30 * time.Second, ""}, {-31 * time.Second, signed.ReasonClock},
		{31 * time.Second, signed.ReasonClock}, {0, ""}} {
		c := signedtest.Conn(now.Add(tc.d))
		h, err := w.Header(c, signedtest.Identity())
		if err != nil {
			t.Fatal(err)
		}
		v := verifier(t, signedtest.Policy())
		signed.SetNow(v, func() time.Time { return now.Add(999 * time.Millisecond) })
		_, err = read(v, h, signedtest.Src)
		if got := signed.ReasonOf(err); got != tc.want {
			t.Errorf("%v: %q (%v)", tc.d, got, err)
		}
		var e *signed.Error
		if tc.want == signed.ReasonClock && (!errors.As(err, &e) || e.Skew != tc.d || !strings.Contains(err.Error(), "NTP")) {
			t.Errorf("%v: the skew %v: %v", tc.d, e.Skew, err)
		}
	}
}

// TestNAT: a remote address in a permitted prefix needs not be the signed source; the same signed bytes are then
// refused a second time (replay). Without a prefix, the source must agree exactly; the addresses are compared as
// parsed values.
func TestNAT(t *testing.T) {
	now := time.Now()
	h := signedtest.Valid(now)
	nat := netip.MustParseAddrPort("192.168.7.1:31000")
	p := signedtest.Policy()
	v := verifier(t, p)
	var e *signed.Error
	if _, err := read(v, h, nat); signed.ReasonOf(err) != signed.ReasonSrcMismatch || !errors.As(err, &e) ||
		e.Signed != signedtest.Src || e.Remote != nat || !strings.Contains(err.Error(), "192.168.7.1:31000") {
		t.Fatalf("without a prefix: %v", err)
	}
	for _, prefix := range []string{"192.168.7.0/24", "::ffff:192.168.7.0/120"} {
		p.Prefixes = []netip.Prefix{netip.MustParsePrefix(prefix)}
		v = verifier(t, p)
		if _, err := read(v, h, nat); err != nil {
			t.Fatalf("%s: %v", prefix, err)
		}
		if _, err := read(v, h, netip.AddrPortFrom(nat.Addr(), 31001)); signed.ReasonOf(err) != signed.ReasonReplay {
			t.Fatalf("%s: the second time: %v", prefix, err)
		}
		if _, err := read(v, signedtest.Valid(now.Add(time.Second)), nat); err != nil {
			t.Fatalf("%s: another header: %v", prefix, err)
		}
		if _, err := read(v, signedtest.Valid(now), netip.MustParseAddrPort("192.168.8.1:31000")); signed.ReasonOf(err) !=
			signed.ReasonSrcMismatch {
			t.Fatalf("%s: outside the prefix: %v", prefix, err)
		}
		// The exact source is not a NAT: no replay cache (the address and the port of a TCP connection prove it).
		for range 2 {
			if _, err := read(v, h, signedtest.Src); err != nil {
				t.Fatalf("%s: the exact source: %v", prefix, err)
			}
		}
	}
	// An invalid remote address is never the source and never in a prefix.
	if _, err := read(v, h, netip.AddrPort{}); signed.ReasonOf(err) != signed.ReasonSrcMismatch {
		t.Fatalf("no remote address: %v", err)
	}
}

// TestPrefixOtherReplica (S-533): with a permitted source prefix, the replay cache is in one verifier. A second
// verifier of the same service (another replica of the backend) accepts the same header from another address of the
// prefix within the time window. doc/admin/service-identity.md names this limit.
func TestPrefixOtherReplica(t *testing.T) {
	now := time.Now()
	h := signedtest.Valid(now)
	p := signedtest.Policy()
	p.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}
	a, b := verifier(t, p), verifier(t, p)
	if _, err := read(a, h, netip.MustParseAddrPort("192.168.7.1:31000")); err != nil {
		t.Fatal(err)
	}
	if _, err := read(b, h, netip.MustParseAddrPort("192.168.7.9:41000")); err != nil {
		t.Fatalf("the other replica: %v", err)
	}
	// Without a prefix, the signed source binds the header to the connection of the proxy.
	q := signedtest.Policy()
	if _, err := read(verifier(t, q), h, netip.MustParseAddrPort("192.168.7.9:41000")); signed.ReasonOf(err) !=
		signed.ReasonSrcMismatch {
		t.Fatalf("without a prefix: %v", err)
	}
}

// TestReplayExpires: the replay cache keeps an entry until the check of the time refuses the header, and then drops
// it.
func TestReplayExpires(t *testing.T) {
	now := time.Unix(1767225600, 0)
	p := signedtest.Policy()
	p.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}
	v := verifier(t, p)
	clock := now
	signed.SetNow(v, func() time.Time { return clock })
	nat := netip.MustParseAddrPort("192.168.7.1:31000")
	h := signedtest.Valid(now)
	if _, err := read(v, h, nat); err != nil {
		t.Fatal(err)
	}
	clock = now.Add(30*time.Second + 999*time.Millisecond)
	if _, err := read(v, h, nat); signed.ReasonOf(err) != signed.ReasonReplay {
		t.Fatalf("at the end of the window: %v", err)
	}
	clock = now.Add(31 * time.Second)
	if _, err := read(v, h, nat); signed.ReasonOf(err) != signed.ReasonClock {
		t.Fatalf("after the window: %v", err)
	}
	clock = now.Add(2 * time.Minute)
	if _, err := read(v, signedtest.Valid(clock), nat); err != nil {
		t.Fatal(err)
	}
	if n := signed.ReplayLen(v); n != 1 {
		t.Fatalf("the cache has %d entries after the expiry, want 1", n)
	}
}

// TestAddresses: IPv6 connections, and an IPv4-mapped source in the writer and in the remote address.
func TestAddresses(t *testing.T) {
	now := time.Now()
	w := signedtest.Writer(now)
	for _, tc := range []struct{ src, remote string }{
		{"[fd10::7]:40000", "[fd10::7]:40000"},
		{"[::ffff:10.244.1.7]:40000", "10.244.1.7:40000"},
		{"10.244.1.7:40000", "[::ffff:10.244.1.7]:40000"},
	} {
		c := signedtest.Conn(now)
		c.Src = netip.MustParseAddrPort(tc.src)
		h, err := w.Header(c, signedtest.Identity())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := read(verifier(t, signedtest.Policy()), h, netip.MustParseAddrPort(tc.remote)); err != nil {
			t.Errorf("%s from %s: %v", tc.src, tc.remote, err)
		}
	}
}

// chainOf returns a chain file of the test network with a version 2 that has the nodes of nodes, signed by the voter
// of version 1.
func chainOf(t *testing.T, nodes ...*signv1.ManifestNode) []byte {
	t.Helper()
	v1 := signedtest.Manifest()
	c, err := manifest.New(v1, manifest.Fingerprint(v1))
	if err != nil {
		t.Fatal(err)
	}
	body, err := c.Next(&signv1.Manifest{VersionFormat: 1, NetworkId: signedtest.NetworkID, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.NodeKey()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := signed.ChainFile([]*signv1.Signed{v1, v2})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestChain: the node keys of the newest manifest of the chain sign the statements; a removed node does not.
func TestChain(t *testing.T) {
	now := time.Now()
	k2 := signedtest.OtherKey()
	n1 := &signv1.ManifestNode{Id: signedtest.NodeID, Role: signv1.ManifestNode_ROLE_VOTER,
		ApiPubkey: signedtest.NodeKey().Public().(ed25519.PublicKey)}
	n2 := &signv1.ManifestNode{Id: "node_2", Role: signv1.ManifestNode_ROLE_NONVOTER,
		ApiPubkey: k2.Public().(ed25519.PublicKey)}
	st2 := signedtest.NewStatement(now)
	st2.NodeId = "node_2"
	header := func(st *signv1.ServiceIdKey, k ed25519.PrivateKey) []byte {
		w := &signed.Writer{Statement: signedtest.Statement(st, k), Key: signedtest.ProxyKey()}
		h, err := w.Header(signedtest.Conn(now), signedtest.Identity())
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	v2, noKey := signedtest.NewStatement(now), signedtest.NewStatement(now)
	v2.Version, noKey.SigningPubkey = 2, nil
	p := signedtest.Policy()
	p.Chain = chainOf(t, n1, n2)
	v := verifier(t, p)
	for name, tc := range map[string]struct {
		h    []byte
		want signed.Reason
	}{
		"node 1":                    {header(signedtest.NewStatement(now), signedtest.NodeKey()), ""},
		"node 2":                    {header(st2, k2), ""},
		"node 2 names node 1":       {header(signedtest.NewStatement(now), k2), signed.ReasonBadChain},
		"a statement of version 2":  {header(v2, signedtest.NodeKey()), signed.ReasonOldReader},
		"a statement without a key": {header(noKey, signedtest.NodeKey()), signed.ReasonBadChain},
	} {
		if _, err := read(v, tc.h, signedtest.Src); signed.ReasonOf(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Version 2 without node 1: its statements are refused.
	p.Chain = chainOf(t, &signv1.ManifestNode{Id: "node_2", Role: signv1.ManifestNode_ROLE_VOTER,
		ApiPubkey: k2.Public().(ed25519.PublicKey)})
	v = verifier(t, p)
	_, err := read(v, header(signedtest.NewStatement(now), signedtest.NodeKey()), signedtest.Src)
	if signed.ReasonOf(err) != signed.ReasonBadChain {
		t.Fatalf("a removed node: %v", err)
	}
	if _, err := read(v, header(st2, k2), signedtest.Src); err != nil {
		t.Fatal(err)
	}
	// SetChain: a bad chain is an error, and the verifier keeps its chain.
	if err := v.SetChain([]byte("x")); signed.ReasonOf(err) != signed.ReasonBadChain {
		t.Fatalf("SetChain: %v", err)
	}
	if _, err := read(v, header(st2, k2), signedtest.Src); err != nil {
		t.Fatalf("after a bad SetChain: %v", err)
	}
}

// TestNewRefuses: the policy fails closed: the pin, the test anchor, the service, the chain and the prefixes.
func TestNewRefuses(t *testing.T) {
	other := &signv1.Manifest{VersionFormat: 1, NetworkId: "net_other", Nodes: []*signv1.ManifestNode{{Id: "n",
		Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: signedtest.OtherKey().Public().(ed25519.PublicKey)}}}
	body, _ := manifest.First(other)
	otherV1, _ := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.OtherKey()))
	otherChain, _ := signed.ChainFile([]*signv1.Signed{otherV1})
	for name, tc := range map[string]struct {
		f    func(*signed.Policy)
		want signed.Reason
	}{
		"no pin":                               {func(p *signed.Policy) { p.Network = "" }, signed.ReasonWrongNetwork},
		"a short pin":                          {func(p *signed.Policy) { p.Network = "abcd" }, signed.ReasonWrongNetwork},
		"the test network without the setting": {func(p *signed.Policy) { p.TestAnchor = false }, signed.ReasonWrongNetwork},
		"the setting with another network": {func(p *signed.Policy) {
			p.Network = strings.Repeat("ab", 32)
		}, signed.ReasonWrongNetwork},
		"no service":                 {func(p *signed.Policy) { p.Service = "" }, signed.ReasonWrongService},
		"no chain":                   {func(p *signed.Policy) { p.Chain = nil }, signed.ReasonBadChain},
		"a chain that is not base64": {func(p *signed.Policy) { p.Chain = []byte("!!") }, signed.ReasonBadChain},
		"a chain over the limit": {func(p *signed.Policy) { p.Chain = make([]byte, signed.MaxChain+1) },
			signed.ReasonBadChain},
		"a chain that does not lead to the pin": {func(p *signed.Policy) { p.Chain = otherChain }, signed.ReasonBadChain},
		"an invalid prefix": {func(p *signed.Policy) { p.Prefixes = []netip.Prefix{{}} },
			signed.ReasonSrcMismatch},
	} {
		p := signedtest.Policy()
		tc.f(&p)
		if _, err := signed.New(p); signed.ReasonOf(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Blanks and line ends in the chain file and upper case in the pin are permitted.
	p := signedtest.Policy()
	p.Network = strings.ToUpper(p.Network)
	f := string(p.Chain)
	p.Chain = []byte(f[:10] + "\n " + f[10:] + "\n")
	if _, err := signed.New(p); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrent: one verifier for many connections at once (go test -race finds a data race).
func TestConcurrent(t *testing.T) {
	now := time.Now()
	p := signedtest.Policy()
	p.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}
	v := verifier(t, p)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			h := signedtest.Valid(now.Add(time.Duration(i) * time.Second))
			if _, err := read(v, h, netip.MustParseAddrPort("192.168.7.1:1")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestReasonOf(t *testing.T) {
	if signed.ReasonOf(nil) != "" || signed.ReasonOf(errors.New("x")) != signed.ReasonBadHeader {
		t.Fatal("ReasonOf")
	}
	_, err := read(verifier(t, signedtest.Policy()), []byte("GET / HTTP/1.1\r\n\r\n"), signedtest.Src)
	if signed.ReasonOf(err) != signed.ReasonBadHeader || !errors.Is(err, serviceid.ErrHeader) {
		t.Fatalf("%v", err)
	}
}

func FuzzVerify(f *testing.F) {
	now := time.Now()
	for _, c := range signedtest.Cases(now) {
		f.Add(c.Header)
	}
	v := verifier(f, signedtest.Policy())
	f.Fuzz(func(t *testing.T, b []byte) {
		id, err := read(v, b, signedtest.Src)
		if err != nil {
			var e *signed.Error
			if !errors.As(err, &e) || e.Reason == "" || !errors.Is(err, serviceid.ErrHeader) {
				t.Fatalf("an error without a reason: %v", err)
			}
			return
		}
		if id.V != serviceid.Version || id.Network != signed.TestNetwork || id.Service != signedtest.Service {
			t.Fatalf("an accepted identity: %+v", id)
		}
	})
}

// The connection from a proxy of a host to a backend of the same host (plan 71 §6a).
var (
	loopSrc = netip.MustParseAddrPort("127.0.0.1:40000")
	loopDst = netip.MustParseAddrPort("127.0.0.1:8080")
)

// hostPolicy is the policy of a backend on the host of the proxy that started a minute before now.
func hostPolicy(now time.Time) signed.Policy {
	p := signedtest.Policy()
	p.Destinations, p.Start = []netip.AddrPort{loopDst}, now.Add(-time.Minute)
	return p
}

// TestHostPolicyNecessary (S-615): a header with a loopback source is refused when the policy has no start or no
// destination: else a local process could send a copied header after a restart of the backend.
func TestHostPolicyNecessary(t *testing.T) {
	now := time.Now()
	for want, edit := range map[signed.Reason]func(*signed.Policy){
		signed.ReasonBeforeStart:      func(p *signed.Policy) { p.Start = time.Time{} },
		signed.ReasonWrongDestination: func(p *signed.Policy) { p.Destinations = nil },
		"":                            func(*signed.Policy) {},
	} {
		p := hostPolicy(now)
		edit(&p)
		if _, err := read(verifier(t, p), loopHeader(t, now), loopSrc); signed.ReasonOf(err) != want {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// FuzzVerifyHost: the policy of a backend on the host of the proxy. An accepted header is for the destination, after
// the start, and is refused a second time.
func FuzzVerifyHost(f *testing.F) {
	now := time.Now()
	f.Add(loopHeader(f, now), int64(0))
	f.Add(loopHeader(f, now), int64(-60))
	f.Add(loopHeader(f, now.Add(-20*time.Second)), int64(-10))
	for _, c := range signedtest.Cases(now) {
		f.Add(c.Header, int64(-60))
	}
	f.Fuzz(func(t *testing.T, b []byte, start int64) {
		p := hostPolicy(now)
		p.Start = now.Add(time.Duration(start%3600) * time.Second)
		v := verifier(t, p)
		id, err := read(v, b, loopSrc)
		if err != nil {
			return
		}
		if id.Service != signedtest.Service || start%3600 >= 0 {
			t.Fatalf("accepted with the start %d: %+v", start, id)
		}
		if _, err := read(v, b, loopSrc); signed.ReasonOf(err) != signed.ReasonReplay {
			t.Fatalf("accepted a second time: %v", err)
		}
	})
}

func loopHeader(t testing.TB, at time.Time) []byte {
	t.Helper()
	c := signedtest.Conn(at)
	c.Src, c.Dst = loopSrc, loopDst
	h, err := signedtest.Writer(at).Header(c, signedtest.Identity())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestLoopbackReplay (plan 71 §6a): all processes of a host have the loopback address, and one of them can use the
// source port again. The same header is refused a second time without a permitted prefix.
func TestLoopbackReplay(t *testing.T) {
	v, h := verifier(t, hostPolicy(time.Now())), loopHeader(t, time.Now())
	if _, err := read(v, h, loopSrc); err != nil {
		t.Fatal(err)
	}
	if _, err := read(v, h, loopSrc); signed.ReasonOf(err) != signed.ReasonReplay {
		t.Fatalf("the copied header: %v", err)
	}
}

// TestStart (plan 71 §6a, attack 1): a local process takes the port of a stopped backend, gets a header and sends it
// to the backend after its start. The time of the header must be after the second of the start.
func TestStart(t *testing.T) {
	now := time.Unix(1767225600, 0)
	for _, tc := range []struct {
		start time.Time
		want  signed.Reason
	}{{now.Add(-time.Second), ""}, {now.Add(-time.Millisecond), ""}, {now, signed.ReasonBeforeStart},
		{now.Add(900 * time.Millisecond), signed.ReasonBeforeStart}, {now.Add(5 * time.Second), signed.ReasonBeforeStart}} {
		p := hostPolicy(now)
		p.Start = tc.start
		v := verifier(t, p)
		signed.SetNow(v, func() time.Time { return now.Add(6 * time.Second) })
		if _, err := read(v, loopHeader(t, now), loopSrc); signed.ReasonOf(err) != tc.want {
			t.Errorf("the start %v: %v, want %q", tc.start, err, tc.want)
		}
	}
}

// TestDestination (plan 71 §6a, attack 2): the backend of one port sends a header that it got to the port of another
// backend of the same service. The signed destination must be in the policy; also behind a published port.
func TestDestination(t *testing.T) {
	p := hostPolicy(time.Now())
	p.Prefixes = []netip.Prefix{netip.MustParsePrefix("10.88.0.1/32")}
	for _, tc := range []struct {
		dst  string
		want signed.Reason
	}{{"127.0.0.1:8080", ""}, {"[::ffff:127.0.0.1]:8080", ""}, {"127.0.0.1:8081", signed.ReasonWrongDestination},
		{"[::1]:8080", signed.ReasonWrongDestination}} {
		p.Destinations = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort(tc.dst)}
		for _, remote := range []netip.AddrPort{loopSrc, netip.MustParseAddrPort("10.88.0.1:5555")} {
			if _, err := read(verifier(t, p), loopHeader(t, time.Now()), remote); signed.ReasonOf(err) != tc.want {
				t.Errorf("the destination %s from %s: %v, want %q", tc.dst, remote, err, tc.want)
			}
		}
	}
	p.Destinations = []netip.AddrPort{{}}
	if _, err := signed.New(p); signed.ReasonOf(err) != signed.ReasonWrongDestination {
		t.Errorf("a destination that is not valid: %v", err)
	}
}

// TestHeaderDoesNotBindTheData records a limit (doc/admin/kubernetes.md, "The pod network"): the signature covers the
// header, not the bytes after it. A relay on the path that keeps the signed header of a caller and sends its own bytes
// after it (for example its own TLS session, in place of the TLS of the client) gets the identity of the caller. Only
// the pod network (a source check, no NET_RAW) or a client authentication in the application stops it.
func TestHeaderDoesNotBindTheData(t *testing.T) {
	// The proxy sent the header and then the TLS of the client; the relay keeps the header and sends its own bytes.
	header := signedtest.Valid(time.Now())
	relayed := bytes.NewReader(append(append([]byte{}, header...), "the TLS of the relay"...))
	id, err := verifier(t, signedtest.Policy()).ReadHeader(relayed, signedtest.Src)
	if err != nil || id.Login != "anna" {
		t.Fatalf("the relayed header: %+v, %v", id, err)
	}
	rest := make([]byte, relayed.Len())
	_, _ = relayed.Read(rest)
	if string(rest) != "the TLS of the relay" {
		t.Fatalf("the bytes after the header: %q", rest)
	}
}

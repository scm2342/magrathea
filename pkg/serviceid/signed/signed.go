// Package signed verifies the identity of the caller that the proxy of a published Kubernetes Service (plan 66 §5) or
// of a device service with a backend signed:<address> (plan 71) gives to its backend on a TCP port, and writes it for
// the proxy.
//
// The proxy writes the header of the PROXY protocol version 2 of pkg/serviceid with the value of the version 2 in the
// TLV 0xE0, and a second TLV 0xE1 with its signature:
//
//	{"v":1,"signed":"<base64 of the signed bytes>","sig":"<base64>","statement":"<base64>"}
//
// The signed bytes are one JSON object: the time, the addresses of the TCP connection from the proxy to the backend,
// and the SHA-256 of the value of 0xE0, of the address block of the header and of the statement. The statement
// (ServiceIdKey) of the signer of a server node gives the signing key of the proxy, the field service and the
// lifetime of the certificate of the proxy. The Verifier checks the statement through the manifest chain from the
// pinned network fingerprint, the signature, the hashes, the time, the service and the source address. Each failure
// is an *Error with a Reason. No field of 0xE0 is used before all checks pass.
//
// The package uses the Go standard library, protobuf and the minimal packages of Magrathea for the signatures and the
// manifest chain. The API has version 0: no promise of compatibility before 1.0.
package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"google.golang.org/protobuf/proto"
)

const (
	// Version is the version of the value of the TLV 0xE1 (its field v).
	Version = 1
	// Window is the maximum difference between the time of the signed bytes and the clock of the backend, in both
	// directions.
	Window = 30 * time.Second
	// ReplayWindow is the maximum time for which the replay cache keeps the signed bytes of a connection through a
	// permitted source prefix: an entry stays until the check of the time refuses the header (its time + Window + 1
	// second, because the time has whole seconds).
	ReplayWindow = 2*Window + time.Second
	// MaxChain is the maximum length of the chain file (bytes).
	MaxChain = 1 << 20
	// MaxReplay is the maximum number of entries of the replay cache. A full cache refuses each connection through a
	// permitted source prefix (fail closed) until entries expire.
	MaxReplay = 1 << 18
	// TestNetwork is the fingerprint of the test network of the package signedtest. Its keys are public: a Verifier
	// accepts this pin only with Policy.TestAnchor, and Policy.TestAnchor only with this pin.
	TestNetwork = "993c139721d439ffbd35006173914b25aa295b0a7199efb47b4261f43b0a3a37"
)

// Reason is the reason code of a refused header: the same in the Go package, the C library, the log of the sidecar
// and its counters.
type Reason string

// The reason codes (plan 66 §7).
const (
	// ReasonBadHeader: the header or a value is not in the format (pkg/serviceid; the JSON or the base64 of 0xE1).
	ReasonBadHeader Reason = "bad-header"
	// ReasonNoSignature: the header has no TLV 0xE1.
	ReasonNoSignature Reason = "no-signature"
	// ReasonBadSignature: the signature is not valid for the key of the statement, or a hash does not agree with the
	// header.
	ReasonBadSignature Reason = "bad-signature"
	// ReasonBadChain: the chain does not lead to the pin, or a node of the chain did not sign the statement.
	ReasonBadChain Reason = "bad-chain"
	// ReasonStatementExpired: the time of the signed bytes is not in the lifetime of the statement.
	ReasonStatementExpired Reason = "statement-expired"
	// ReasonWrongNetwork: the statement or the value of 0xE0 is for another network than the pin.
	ReasonWrongNetwork Reason = "wrong-network"
	// ReasonWrongService: the statement or the value of 0xE0 is for another service than the policy.
	ReasonWrongService Reason = "wrong-service"
	// ReasonClock: the time of the signed bytes differs from the clock of the backend by more than Window.
	ReasonClock Reason = "clock"
	// ReasonSrcMismatch: the signed source is not the remote address of the connection, and the remote address is in
	// no permitted source prefix.
	ReasonSrcMismatch Reason = "src-mismatch"
	// ReasonReplay: the signed bytes came already through a permitted source prefix or from the loopback address in the
	// last ReplayWindow.
	ReasonReplay Reason = "replay"
	// ReasonWrongDestination: the signed destination is not in the policy: the header is for another port. Also: the
	// signed source is a loopback address, and the policy has no destination.
	ReasonWrongDestination Reason = "wrong-destination"
	// ReasonBeforeStart: the time of the signed bytes is not after the start of the backend. Also: the signed source is a
	// loopback address, and the policy has no start.
	ReasonBeforeStart Reason = "before-start"
	// ReasonOldReader: the header has a version that this reader does not know: update the reader.
	ReasonOldReader Reason = "old-reader"
)

// Error is the error of a refused header. It never has a field of the value of 0xE0. It wraps serviceid.ErrHeader.
type Error struct {
	Reason Reason
	Detail string
	// Skew is the time of the signed bytes minus the clock of the backend (ReasonClock).
	Skew time.Duration
	// Signed and Remote are the signed source and the remote address of the connection (ReasonSrcMismatch).
	Signed, Remote netip.AddrPort
}

func (e *Error) Error() string {
	msg := "serviceid: " + string(e.Reason)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	switch e.Reason {
	case ReasonClock:
		msg += fmt.Sprintf(" (the skew %v; check the NTP of the node)", e.Skew)
	case ReasonSrcMismatch:
		msg += fmt.Sprintf(" (the signed source %v, the remote address %v; a NAT: use the sidecar or a prefix list)",
			e.Signed, e.Remote)
	case ReasonOldReader:
		msg += " (update the reader)"
	}
	return msg
}

// Unwrap returns serviceid.ErrHeader.
func (e *Error) Unwrap() error { return serviceid.ErrHeader }

// ReasonOf returns the reason code of an error of this package: empty for nil, ReasonBadHeader for another error.
func ReasonOf(err error) Reason {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonBadHeader
}

func fail(r Reason, format string, args ...any) *Error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, args...)}
}

// Policy is the configuration of a Verifier.
type Policy struct {
	// Network is the pinned network fingerprint (64 hex digits): the field network of 0xE0.
	Network string
	// Service is the field service of the statement and of 0xE0: <service>.<namespace>.<cluster> for a Kubernetes
	// Service, <service>.<device> for a service of a device.
	Service string
	// Chain is the chain file: base64 of the message ManifestChain (blanks and line ends are permitted).
	Chain []byte
	// Prefixes are the permitted source prefixes behind a NAT: a connection whose remote address is in one of them
	// needs not have the signed source. Then the replay cache refuses the same signed bytes a second time.
	Prefixes []netip.Prefix
	// Destinations are the addresses that the proxy connects to (the field dst of the signed bytes); empty: no check. A
	// backend on the host of the proxy sets it: all processes of a host have the same source address, and the backend of
	// another port could send a header that it got (plan 71 §6a). Behind a published port, it is the published address.
	// Without it, a header with a signed loopback source is refused.
	Destinations []netip.AddrPort
	// Start is the time after the backend opened its port; zero: no check. A header of this second or before it is
	// refused: another local process could have the port before the backend. A backend on the host of the proxy sets it.
	// Without it, a header with a signed loopback source is refused.
	Start time.Time
	// TestAnchor permits the pin TestNetwork (only for tests: its keys are public).
	TestAnchor bool
}

// Verifier verifies the headers of the connections of one backend. It is safe for concurrent use. The replay cache
// is its only state.
type Verifier struct {
	network  string // the pin, lower case
	pin      []byte
	service  string
	prefixes []netip.Prefix
	dsts     []netip.AddrPort
	start    time.Time
	now      func() time.Time

	mu      sync.Mutex
	chain   *chain
	replay  map[[32]byte]time.Time
	replayQ []replayEntry
}

type replayEntry struct {
	sum [32]byte
	end time.Time
}

// chain is the part of a verified manifest chain that the verifier needs.
type chain struct {
	networkID string
	keys      sign.KeySet           // the node keys of the newest manifest
	nodes     map[sign.KeyID]string // the node ID of each key
}

// New returns a Verifier for the policy p. It verifies the chain from the pin.
func New(p Policy) (*Verifier, error) {
	network := strings.ToLower(strings.TrimSpace(p.Network))
	pin, err := hex.DecodeString(network)
	if err != nil || len(pin) != sha256.Size {
		return nil, fail(ReasonWrongNetwork, "the pinned network is not a fingerprint of 64 hex digits")
	}
	if (network == TestNetwork) != p.TestAnchor {
		return nil, fail(ReasonWrongNetwork, "the test network needs the test setting, and the test setting the test network")
	}
	if p.Service == "" {
		return nil, fail(ReasonWrongService, "the policy has no service")
	}
	for _, pr := range p.Prefixes {
		if !pr.IsValid() {
			return nil, fail(ReasonSrcMismatch, "a permitted source prefix is not valid")
		}
	}
	for _, d := range p.Destinations {
		if !d.IsValid() {
			return nil, fail(ReasonWrongDestination, "a destination of the policy is not valid")
		}
	}
	v := &Verifier{network: network, pin: pin, service: p.Service, start: p.Start, now: time.Now,
		replay: map[[32]byte]time.Time{}}
	for _, pr := range p.Prefixes {
		v.prefixes = append(v.prefixes, netip.PrefixFrom(pr.Addr().Unmap(), unmapBits(pr)).Masked())
	}
	for _, d := range p.Destinations {
		v.dsts = append(v.dsts, unmap(d))
	}
	if err := v.SetChain(p.Chain); err != nil {
		return nil, err
	}
	return v, nil
}

// unmapBits returns the prefix length of p for its unmapped address.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return max(p.Bits()-96, 0)
	}
	return p.Bits()
}

// SetChain verifies a new chain file from the pin and uses it for the next headers (for example after a change of the
// ConfigMap). After an error, the Verifier keeps its chain.
func (v *Verifier) SetChain(file []byte) error {
	c, err := parseChain(file, v.pin)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.chain = c
	v.mu.Unlock()
	return nil
}

// ParseChain decodes a chain file (base64 of ManifestChain).
func ParseChain(file []byte) ([]*signv1.Signed, error) {
	if len(file) > MaxChain {
		return nil, fail(ReasonBadChain, "the chain has %d bytes (at most %d)", len(file), MaxChain)
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(file)), ""))
	if err != nil {
		return nil, fail(ReasonBadChain, "the chain is not base64")
	}
	mc := &signv1.ManifestChain{}
	if err := proto.Unmarshal(b, mc); err != nil {
		return nil, fail(ReasonBadChain, "the chain: %v", err)
	}
	if len(mc.GetManifests()) == 0 {
		return nil, fail(ReasonBadChain, "the chain has no manifest")
	}
	return mc.GetManifests(), nil
}

// ChainFile returns the chain file of the signed manifests from version 1.
func ChainFile(manifests []*signv1.Signed) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.ManifestChain{Manifests: manifests})
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(b)), nil
}

func parseChain(file, pin []byte) (*chain, error) {
	ms, err := ParseChain(file)
	if err != nil {
		return nil, err
	}
	c, err := manifest.New(ms[0], pin)
	if err != nil {
		return nil, fail(ReasonBadChain, "the chain does not lead to the pinned network: %v", err)
	}
	for _, m := range ms[1:] {
		if err := c.Append(m); err != nil {
			return nil, fail(ReasonBadChain, "the chain: %v", err)
		}
	}
	cur := c.Current()
	out := &chain{networkID: cur.GetNetworkId(), keys: sign.KeySet{}, nodes: map[sign.KeyID]string{}}
	for _, n := range cur.GetNodes() {
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		out.keys[k.ID()] = k
		out.nodes[k.ID()] = n.GetId()
	}
	return out, nil
}

// proof is the value of the TLV 0xE1.
type proof struct {
	V         int    `json:"v"`
	Signed    string `json:"signed"`
	Sig       string `json:"sig"`
	Statement string `json:"statement"`
}

// Bytes is the content of the signed bytes of the TLV 0xE1.
type Bytes struct {
	Time      int64  `json:"time"`      // Unix seconds
	Src       string `json:"src"`       // the source of the TCP connection from the proxy to the backend
	Dst       string `json:"dst"`       // the destination of that connection
	Value     string `json:"value"`     // base64 of the SHA-256 of the value of 0xE0
	Addresses string `json:"addresses"` // base64 of the SHA-256 of the address block of the header
	Statement string `json:"statement"` // base64 of the SHA-256 of the statement
}

// NewBytes returns the signed bytes for a header with the address block addresses, the value of 0xE0 value and the
// statement statement, on the connection from src to dst at the time t.
func NewBytes(t time.Time, src, dst netip.AddrPort, addresses, value, statement []byte) Bytes {
	return Bytes{Time: t.Unix(), Src: unmap(src).String(), Dst: unmap(dst).String(), Value: sum(value),
		Addresses: sum(addresses), Statement: sum(statement)}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(s[:])
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

// ReadHeader reads one header from r (exactly the header, no byte more) and verifies it. remote is the remote address
// of the TCP connection as the backend sees it.
func (v *Verifier) ReadHeader(r io.Reader, remote netip.AddrPort) (*serviceid.Identity, error) {
	raw, err := serviceid.ReadRaw(r)
	if err != nil {
		return nil, &Error{Reason: ReasonBadHeader, Detail: strings.TrimPrefix(err.Error(), serviceid.ErrHeader.Error()+": ")}
	}
	return v.Verify(raw, remote)
}

// Verify verifies a header that serviceid.ReadRaw read from a connection with the remote address remote (as the
// backend sees it). It returns the identity (the version 2, with the overlay addresses of the header) only when all
// checks pass.
func (v *Verifier) Verify(raw *serviceid.Raw, remote netip.AddrPort) (*serviceid.Identity, error) {
	if raw == nil {
		return nil, fail(ReasonBadHeader, "no header")
	}
	if len(raw.Signed) == 0 {
		return nil, fail(ReasonNoSignature, "the header has no TLV 0xE1")
	}
	p, err := parseProof(raw.Signed)
	if err != nil {
		return nil, err
	}
	signedBytes, err1 := base64.StdEncoding.DecodeString(p.Signed)
	sig, err2 := base64.StdEncoding.DecodeString(p.Sig)
	stBytes, err3 := base64.StdEncoding.DecodeString(p.Statement)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fail(ReasonBadHeader, "the TLV 0xE1 has a field that is not base64")
	}
	v.mu.Lock()
	c := v.chain
	v.mu.Unlock()
	st, err := c.statement(stBytes)
	if err != nil {
		return nil, err
	}
	key := ed25519.PublicKey(st.GetSigningPubkey())
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, sign.Message(sign.PurposeServiceID, signedBytes), sig) {
		return nil, fail(ReasonBadSignature, "the signature is not valid for the key of the statement")
	}
	b, err := parseBytes(signedBytes)
	if err != nil {
		return nil, err
	}
	switch {
	case b.Value != sum(raw.Value):
		return nil, fail(ReasonBadSignature, "the hash of the value of 0xE0")
	case b.Addresses != sum(raw.Addresses):
		return nil, fail(ReasonBadSignature, "the hash of the address block")
	case b.Statement != sum(stBytes):
		return nil, fail(ReasonBadSignature, "the hash of the statement")
	}
	if ms := b.Time * 1000; ms < st.GetNotBeforeMs() || ms > st.GetNotAfterMs() {
		return nil, fail(ReasonStatementExpired, "the time %s is not in the lifetime of the statement (%s to %s)",
			time.Unix(b.Time, 0).UTC().Format(time.RFC3339), time.UnixMilli(st.GetNotBeforeMs()).UTC().Format(time.RFC3339),
			time.UnixMilli(st.GetNotAfterMs()).UTC().Format(time.RFC3339))
	}
	if st.GetService() != v.service {
		return nil, fail(ReasonWrongService, "the statement is for the service %q", st.GetService())
	}
	now := v.now()
	if skew := time.Unix(b.Time, 0).Sub(now.Truncate(time.Second)); skew > Window || skew < -Window {
		return nil, &Error{Reason: ReasonClock, Detail: "the time of the header is not near the clock", Skew: skew}
	}
	src, err1 := netip.ParseAddrPort(b.Src)
	dst, err2 := netip.ParseAddrPort(b.Dst)
	if err1 != nil || err2 != nil {
		return nil, fail(ReasonBadHeader, "the signed addresses")
	}
	src, remote = unmap(src), unmap(remote)
	// A loopback source: the proxy is on the host of the backend. The source does not separate the processes of a host,
	// so the policy must have the start and the destinations (S-615), and each header is valid once.
	once := src.Addr().IsLoopback()
	switch {
	case once && v.start.IsZero():
		return nil, fail(ReasonBeforeStart, "the policy has no start: it is necessary for a proxy on the same host")
	case !v.start.IsZero() && b.Time <= v.start.Unix():
		return nil, fail(ReasonBeforeStart, "the time %s of the header is not after the start of the backend",
			time.Unix(b.Time, 0).UTC().Format(time.RFC3339))
	case once && len(v.dsts) == 0:
		return nil, fail(ReasonWrongDestination, "the policy has no destination: it is necessary for a proxy on the same host")
	}
	if len(v.dsts) > 0 && !slices.Contains(v.dsts, unmap(dst)) {
		return nil, fail(ReasonWrongDestination, "the header is for the destination %v", unmap(dst))
	}
	if !remote.IsValid() || src != remote {
		if !v.permitted(remote.Addr()) {
			return nil, &Error{Reason: ReasonSrcMismatch, Detail: "the signed source is not the remote address",
				Signed: src, Remote: remote}
		}
		once = true
	}
	if err := v.checkValue(raw); err != nil {
		return nil, err
	}
	if once {
		end := time.Unix(b.Time, 0).Add(Window + time.Second)
		if err := v.remember(sha256.Sum256(signedBytes), now, end); err != nil {
			return nil, err
		}
	}
	id, _ := parseValue(raw.Value)
	id.V = serviceid.Version
	id.Source, id.Destination = raw.Source, raw.Destination
	return id, nil
}

// parseValue parses the value of 0xE0 with the version 1, or 2 from a proxy of release 0.57 (plan 74 step c; until
// release 0.59).
func parseValue(value []byte) (*serviceid.Identity, error) {
	id, err := serviceid.ParseValue(value, serviceid.Version)
	if err != nil {
		if id2, err2 := serviceid.ParseValue(value, serviceid.VersionSigned); err2 == nil {
			return id2, nil
		}
	}
	return id, err
}

// checkValue checks the value of 0xE0: the version, the format, the network and the service. The errors have no
// field of the value.
func (v *Verifier) checkValue(raw *serviceid.Raw) error {
	var peek struct {
		V json.Number `json:"v"`
	}
	if err := json.Unmarshal(raw.Value, &peek); err == nil {
		if n, err := peek.V.Int64(); err == nil && n > serviceid.VersionSigned {
			return fail(ReasonOldReader, "the value of 0xE0 has the version %d", n)
		}
	}
	id, err := parseValue(raw.Value)
	if err != nil {
		return fail(ReasonBadHeader, "the value of 0xE0 is not valid")
	}
	if id.Network != v.network {
		return fail(ReasonWrongNetwork, "the value of 0xE0 is for another network")
	}
	if id.Service != v.service {
		return fail(ReasonWrongService, "the value of 0xE0 is for another service")
	}
	return nil
}

// permitted reports whether a is in a permitted source prefix.
func (v *Verifier) permitted(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range v.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// remember adds the hash of signed bytes to the replay cache until end; a hash in the cache is ReasonReplay. The
// queue has the order of the inserts; an entry that is not at its front stays in the map after its end, and a later
// insert of the same hash replaces it.
func (v *Verifier) remember(h [32]byte, now, end time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for len(v.replayQ) > 0 && !now.Before(v.replayQ[0].end) {
		e := v.replayQ[0]
		if end, ok := v.replay[e.sum]; ok && end.Equal(e.end) {
			delete(v.replay, e.sum)
		}
		v.replayQ = v.replayQ[1:]
	}
	if end, ok := v.replay[h]; ok && now.Before(end) {
		return fail(ReasonReplay, "the same signed bytes came in the last %v", ReplayWindow)
	}
	if len(v.replay) >= MaxReplay {
		return fail(ReasonReplay, "the replay cache is full (%d entries)", MaxReplay)
	}
	v.replay[h] = end
	v.replayQ = append(v.replayQ, replayEntry{sum: h, end: end})
	return nil
}

func parseProof(b []byte) (*proof, error) {
	var peek struct {
		V json.Number `json:"v"`
	}
	if err := json.Unmarshal(b, &peek); err == nil {
		if n, err := peek.V.Int64(); err == nil && n > Version {
			return nil, fail(ReasonOldReader, "the TLV 0xE1 has the version %d", n)
		}
	}
	var p proof
	if err := strictJSON(b, &p); err != nil || p.V != Version || p.Signed == "" || p.Sig == "" || p.Statement == "" {
		return nil, fail(ReasonBadHeader, "the TLV 0xE1 is not valid")
	}
	return &p, nil
}

func parseBytes(b []byte) (*Bytes, error) {
	var out Bytes
	if err := strictJSON(b, &out); err != nil || out.Time <= 0 || out.Src == "" || out.Dst == "" ||
		out.Value == "" || out.Addresses == "" || out.Statement == "" {
		return nil, fail(ReasonBadHeader, "the signed bytes are not valid")
	}
	return &out, nil
}

// strictJSON decodes one JSON object without unknown fields and without data after it.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the object")
	}
	return nil
}

// statement verifies the statement (a serialized Signed with a ServiceIdKey) with the node keys of the chain.
func (c *chain) statement(b []byte) (*signv1.ServiceIdKey, error) {
	s := &signv1.Signed{}
	if err := proto.Unmarshal(b, s); err != nil {
		return nil, fail(ReasonBadChain, "the statement is not valid")
	}
	ids, err := sign.Verify(sign.PurposeServiceIDKey, s, c.keys)
	if err != nil || len(ids) == 0 {
		return nil, fail(ReasonBadChain, "no node of the chain signed the statement")
	}
	st := &signv1.ServiceIdKey{}
	if err := proto.Unmarshal(s.GetBody(), st); err != nil {
		return nil, fail(ReasonBadChain, "the statement is not valid")
	}
	if st.GetVersion() > 1 {
		return nil, fail(ReasonOldReader, "the statement has the version %d", st.GetVersion())
	}
	signer := false
	for _, id := range ids {
		signer = signer || c.nodes[id] == st.GetNodeId()
	}
	switch {
	case st.GetVersion() != 1:
		return nil, fail(ReasonBadChain, "the statement has the version %d", st.GetVersion())
	case !signer:
		return nil, fail(ReasonBadChain, "the node of the statement did not sign it")
	case st.GetNetworkId() != c.networkID:
		return nil, fail(ReasonWrongNetwork, "the statement is for another network")
	case len(st.GetSigningPubkey()) != ed25519.PublicKeySize:
		return nil, fail(ReasonBadChain, "the statement has no Ed25519 key")
	}
	return st, nil
}

// Writer writes the headers of the proxy: the statement of its signer and its signing key.
type Writer struct {
	Statement []byte             // the serialized Signed with the ServiceIdKey
	Key       ed25519.PrivateKey // the signing key of the statement
}

// Conn is a connection for which the Writer writes a header.
type Conn struct {
	Caller, Service netip.AddrPort // the overlay addresses: the address block of the header
	Src, Dst        netip.AddrPort // the TCP connection from the proxy to the backend
	Time            time.Time
}

// Header returns the header for the connection c with the identity id (a copy with the version 1 goes into 0xE0).
func (w *Writer) Header(c Conn, id *serviceid.Identity) ([]byte, error) {
	if id == nil {
		return nil, errors.New("serviceid: no identity")
	}
	cp := *id
	cp.V = serviceid.Version
	return serviceid.HeaderSigned(c.Caller, c.Service, &cp, func(addresses, value []byte) ([]byte, error) {
		return w.Proof(NewBytes(c.Time, c.Src, c.Dst, addresses, value, w.Statement))
	})
}

// Proof returns the value of the TLV 0xE1 for the signed bytes b.
func (w *Writer) Proof(b Bytes) ([]byte, error) {
	if len(w.Key) != ed25519.PrivateKeySize || len(w.Statement) == 0 {
		return nil, errors.New("serviceid: the writer has no key or no statement")
	}
	signedBytes, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(proof{V: Version, Signed: base64.StdEncoding.EncodeToString(signedBytes),
		Sig:       base64.StdEncoding.EncodeToString(ed25519.Sign(w.Key, sign.Message(sign.PurposeServiceID, signedBytes))),
		Statement: base64.StdEncoding.EncodeToString(w.Statement)})
	if err != nil {
		return nil, err
	}
	if len(out) > serviceid.MaxSigned {
		return nil, fmt.Errorf("serviceid: the TLV 0xE1 has %d bytes (at most %d)", len(out), serviceid.MaxSigned)
	}
	return out, nil
}

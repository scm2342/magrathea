// Package signedtest writes valid and invalid headers of the Kubernetes proxy for tests (plan 66 §7): the test network
// with public keys, the statement, the chain file, and one header of each reason code. A Verifier accepts the test
// network only with Policy.TestAnchor. Do not use it for a real network: each person can sign with its keys.
package signedtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"google.golang.org/protobuf/proto"
)

// The names of the test network.
const (
	NetworkID = "net_serviceid_test"
	NodeID    = "node_serviceid_test"
	Service   = "web.shop.test" // <service>.<namespace>.<cluster>
)

// The addresses of the test connection: the overlay addresses of the header, and the TCP connection from the proxy to
// the backend (Src is the remote address that the backend sees without a NAT).
var (
	Caller      = netip.MustParseAddrPort("10.87.0.5:51000")
	ServiceAddr = netip.MustParseAddrPort("10.87.4.20:443")
	Src         = netip.MustParseAddrPort("10.244.1.7:40000")
	Dst         = netip.MustParseAddrPort("10.244.2.9:8080")
)

// key returns the Ed25519 key with the seed SHA-256(label): the keys of the test network are public.
func key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// NodeKey returns the node key of the server node of the test network.
func NodeKey() ed25519.PrivateKey { return key("magrathea serviceid test node key") }

// ProxyKey returns the signing key of the test proxy.
func ProxyKey() ed25519.PrivateKey { return key("magrathea serviceid test proxy key") }

// OtherKey returns a key that is not in the test network.
func OtherKey() ed25519.PrivateKey { return key("magrathea serviceid test other key") }

// Manifest returns the signed manifest version 1 of the test network: one voter with NodeKey. Its fingerprint is
// signed.TestNetwork.
func Manifest() *signv1.Signed {
	m := &signv1.Manifest{VersionFormat: 1, NetworkId: NetworkID, CreatedMs: 1767225600000,
		Nodes: []*signv1.ManifestNode{{Id: NodeID, Name: "test-node", Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: NodeKey().Public().(ed25519.PublicKey)}}}
	body, err := manifest.First(m)
	if err != nil {
		panic(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(NodeKey()))
	if err != nil {
		panic(err)
	}
	return s
}

// Chain returns the chain file of the test network.
func Chain() []byte {
	b, err := signed.ChainFile([]*signv1.Signed{Manifest()})
	if err != nil {
		panic(err)
	}
	return b
}

// LongerManifests returns a chain of two manifests of the test network: Manifest, then version 2 with the same voter.
func LongerManifests() []*signv1.Signed {
	first := Manifest()
	fp, err := hex.DecodeString(signed.TestNetwork)
	if err != nil {
		panic(err)
	}
	c, err := manifest.New(first, fp)
	if err != nil {
		panic(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, must(c.Next(c.Current())), sign.NewEd25519Signer(NodeKey()))
	if err != nil {
		panic(err)
	}
	return []*signv1.Signed{first, s}
}

// Policy returns the policy of a backend of the test network (no permitted source prefix).
func Policy() signed.Policy {
	return signed.Policy{Network: signed.TestNetwork, Service: Service, Chain: Chain(), TestAnchor: true}
}

// NewStatement returns a valid statement for the test proxy at the time now: the certificate started an hour ago and
// ends in 23 hours.
func NewStatement(now time.Time) *signv1.ServiceIdKey {
	return &signv1.ServiceIdKey{Version: 1, NetworkId: NetworkID, NodeId: NodeID, Service: Service,
		SigningPubkey: ProxyKey().Public().(ed25519.PublicKey), NebulaPubkey: make([]byte, 32),
		NotBeforeMs: now.Add(-time.Hour).UnixMilli(), NotAfterMs: now.Add(23 * time.Hour).UnixMilli(),
		PublicationId: "k8p_test", TimeMs: now.UnixMilli()}
}

// Statement returns the serialized Signed of st, signed with k (purpose "serviceid-key").
func Statement(st *signv1.ServiceIdKey, k ed25519.PrivateKey) []byte {
	s, err := sign.SignMessage(sign.PurposeServiceIDKey, st, sign.NewEd25519Signer(k))
	if err != nil {
		panic(err)
	}
	b, err := proto.Marshal(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Writer returns the writer of the test proxy with a valid statement at the time now.
func Writer(now time.Time) *signed.Writer {
	return &signed.Writer{Statement: Statement(NewStatement(now), NodeKey()), Key: ProxyKey()}
}

// Identity returns the identity of a test caller.
func Identity() *serviceid.Identity {
	return &serviceid.Identity{V: serviceid.Version, Network: signed.TestNetwork, Service: Service,
		Kind: serviceid.KindDevice, Device: "laptop", Login: "anna", Groups: []string{"dev"}}
}

// Conn returns the test connection at the time now.
func Conn(now time.Time) signed.Conn {
	return signed.Conn{Caller: Caller, Service: ServiceAddr, Src: Src, Dst: Dst, Time: now}
}

// Valid returns a valid header of the test network at the time now, for the remote address Src.
func Valid(now time.Time) []byte {
	return must(Writer(now).Header(Conn(now), Identity()))
}

// Case is a header and the reason code that a Verifier with Policy gives for it (empty: valid).
type Case struct {
	Name   string
	Reason signed.Reason
	Header []byte
	Remote netip.AddrPort // the remote address of the connection as the backend sees it
}

// Cases returns a valid header and one header for each reason code that one header can show, at the time now. The
// reason replay needs the same header two times through a permitted source prefix: it is not in the list.
func Cases(now time.Time) []Case {
	good := Valid(now)
	raw := mustRaw(good)
	w := Writer(now)
	c := Conn(now)
	other := func(f func(*serviceid.Identity)) []byte {
		id := Identity()
		f(id)
		return must(w.Header(c, id))
	}
	withStatement := func(st *signv1.ServiceIdKey, k ed25519.PrivateKey) []byte {
		w := &signed.Writer{Statement: Statement(st, k), Key: ProxyKey()}
		return must(w.Header(c, Identity()))
	}
	// The value of 0xE1 with a change of its JSON fields.
	proofWith := func(f func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(raw.Signed, &m); err != nil {
			panic(err)
		}
		f(m)
		b, err := json.Marshal(m)
		if err != nil {
			panic(err)
		}
		return Assemble(raw.Addresses, raw.Value, b)
	}
	v3 := []byte(`{"v":3,"network":"` + signed.TestNetwork + `","service":"` + Service + `","kind":"unknown"}`)
	changed, _ := json.Marshal(func() *serviceid.Identity { id := Identity(); id.Login = "mallory"; return id }())
	expired := NewStatement(now.Add(-48 * time.Hour))
	otherService := NewStatement(now)
	otherService.Service = "admin.shop.test"
	otherNode := NewStatement(now)
	otherNetwork := NewStatement(now)
	otherNetwork.NetworkId = "net_other"
	srcConn := c
	srcConn.Src = netip.MustParseAddrPort("10.244.3.3:40000")
	oldConn, newConn := c, c
	oldConn.Time, newConn.Time = now.Add(-time.Minute), now.Add(time.Minute)
	return []Case{
		{"valid", "", good, Src},
		{"valid, the remote address IPv4-mapped", "", good, netip.AddrPortFrom(netip.AddrFrom16(Src.Addr().As16()),
			Src.Port())},
		{"no TLV 0xE1", signed.ReasonNoSignature, Assemble(raw.Addresses, raw.Value, nil), Src},
		{"0xE1 is not JSON", signed.ReasonBadHeader, Assemble(raw.Addresses, raw.Value, []byte("x")), Src},
		{"0xE1 with an unknown field", signed.ReasonBadHeader, proofWith(func(m map[string]any) { m["alg"] = "x" }), Src},
		{"0xE1 of a newer version", signed.ReasonOldReader, proofWith(func(m map[string]any) { m["v"] = 2 }), Src},
		{"0xE0 of a newer version", signed.ReasonOldReader, Assemble(raw.Addresses, v3,
			must(w.Proof(signed.NewBytes(now, Src, Dst, raw.Addresses, v3, w.Statement)))), Src},
		{"a signature of another key", signed.ReasonBadSignature,
			must((&signed.Writer{Statement: w.Statement, Key: OtherKey()}).Header(c, Identity())), Src},
		{"0xE0 changed after the signature", signed.ReasonBadSignature, Assemble(raw.Addresses, changed, raw.Signed), Src},
		{"the address block changed after the signature", signed.ReasonBadSignature,
			Assemble(make([]byte, 12), raw.Value, raw.Signed), Src},
		{"another statement after the signature", signed.ReasonBadSignature, proofWith(func(m map[string]any) {
			m["statement"] = base64.StdEncoding.EncodeToString(Statement(NewStatement(now.Add(time.Second)), NodeKey()))
		}), Src},
		{"a statement of a key outside the chain", signed.ReasonBadChain, withStatement(otherNode, OtherKey()), Src},
		{"a statement of another network", signed.ReasonWrongNetwork, withStatement(otherNetwork, NodeKey()), Src},
		{"an expired statement", signed.ReasonStatementExpired, withStatement(expired, NodeKey()), Src},
		{"a statement of another service", signed.ReasonWrongService, withStatement(otherService, NodeKey()), Src},
		{"0xE0 of another network", signed.ReasonWrongNetwork, other(func(id *serviceid.Identity) {
			id.Network = hex.EncodeToString(make([]byte, 32))
		}), Src},
		{"0xE0 of another service", signed.ReasonWrongService, other(func(id *serviceid.Identity) {
			id.Service = "admin.shop.test"
		}), Src},
		{"an old time", signed.ReasonClock, must(w.Header(oldConn, Identity())), Src},
		{"a time in the future", signed.ReasonClock, must(w.Header(newConn, Identity())), Src},
		{"another source", signed.ReasonSrcMismatch, must(w.Header(srcConn, Identity())), Src},
		{"another source port", signed.ReasonSrcMismatch, good, netip.AddrPortFrom(Src.Addr(), Src.Port()+1)},
	}
}

// Assemble returns a header with the address block addresses (0, 12 or 36 bytes), the TLV 0xE0 with value, and the
// TLV 0xE1 with proof when proof is not nil. It does not check the parts.
func Assemble(addresses, value, proof []byte) []byte {
	fam := map[int]byte{0: 0x00, 12: 0x11, 36: 0x21}[len(addresses)]
	body := append([]byte{}, addresses...)
	body = appendTLV(body, serviceid.TLVType, value)
	if proof != nil {
		body = appendTLV(body, serviceid.SignedTLVType, proof)
	}
	out := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func appendTLV(out []byte, typ byte, v []byte) []byte {
	out = append(out, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(v)))
	return append(out, v...)
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func mustRaw(h []byte) *serviceid.Raw {
	raw, err := serviceid.ReadRaw(bytes.NewReader(h))
	if err != nil {
		panic(err)
	}
	return raw
}

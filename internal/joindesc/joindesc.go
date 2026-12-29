// Package joindesc makes, encodes and verifies join descriptors (plans/03, plans/13, plans/16).
//
// A descriptor is signed by the node key of the node that made the token. With an offline root, it also carries a
// NodeCert: the root signs the node key. The client trusts nothing in the descriptor before it is verified against
// the manifest chain: manifest version 1 must match the network fingerprint of the descriptor, the issuer must be a
// node of the current manifest, and (with a root) the NodeCert must be signed by the root of the manifest.
package joindesc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Encodings (plans/16).
const (
	TextPrefix = "MGJ1:"
	linkPath   = "/j#v1."
	maxText    = 8192
)

// Errors of Verify.
var (
	ErrFormat  = errors.New("joindesc: not a join descriptor")
	ErrInvalid = errors.New("joindesc: the descriptor is not valid for this network")
	ErrExpired = errors.New("joindesc: the descriptor is expired")
)

// Params are the content of a new descriptor.
type Params struct {
	NetworkName  string
	Fingerprint  []byte
	Endpoints    []string // https://host:port
	Pins         [][]byte // SHA-256 of the SPKI of the TLS keys of the nodes
	Token        string   // the value: outside the signature (SignedDescriptor.token); empty: the client adds it
	TokenHash    []byte   // SHA-256 of the token; default: of Token
	Expires      time.Time
	IssuerNodeID string
	Idp          string // without a token: the enrollment with this IdP (release 0.21; Descriptor.oidc_display)
	// WorkloadClass: without a token, for the instances of a class with a ServiceAccount (plan 73 §14).
	WorkloadClass string
}

// Make signs a descriptor with the node key. nodeCert is the NodeCert of the node (nil without an offline root).
func Make(p Params, node sign.Signer, nodeCert *signv1.Signed) (*signv1.SignedDescriptor, error) {
	th := p.TokenHash
	if len(th) == 0 && p.Token != "" {
		th = TokenHash(p.Token)
	}
	// The node signs only the hash of the token (F21 of the security review): a node never needs the value.
	d := &signv1.Descriptor{Version: 1, NetworkName: p.NetworkName, NetworkFingerprint: p.Fingerprint,
		Endpoints: p.Endpoints, Pins: p.Pins, TokenHash: th, ExpiresMs: p.Expires.UnixMilli(), IssuerNodeId: p.IssuerNodeID,
		OidcDisplay: p.Idp, WorkloadClass: p.WorkloadClass}
	signed, err := sign.SignMessage(sign.PurposeDescriptor, d, node)
	if err != nil {
		return nil, err
	}
	return &signv1.SignedDescriptor{Body: signed, NodeCert: nodeCert, Token: p.Token}, nil
}

// WithToken returns the descriptor with the token value (outside the signature).
func WithToken(sd *signv1.SignedDescriptor, token string) *signv1.SignedDescriptor {
	out := proto.Clone(sd).(*signv1.SignedDescriptor)
	out.Token = token
	return out
}

// TokenHash is the SHA-256 of a token value: its name in the state and in the requests.
func TokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// TokenProofKey is the key from a token value (F21 of the security review): its public key is in the state
// (CreateToken.proof_pubkey), and the device signs its enrollment with it. Only who has the value has the key.
func TokenProofKey(token string) sign.Signer {
	seed := sha256.Sum256(append([]byte("magrathea/v1/token-proof\x00"), token...))
	return sign.NewEd25519Signer(ed25519.NewKeyFromSeed(seed[:]))
}

// NodeCertBody returns the body of the NodeCert (the root signs it, purpose node-cert).
func NodeCertBody(nodeID string, nodeKey ed25519.PublicKey, fingerprint []byte, notAfter time.Time) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.NodeCert{Version: 1, NodeId: nodeID,
		NodePubkey: nodeKey, NetworkFingerprint: fingerprint, NotAfterMs: notAfter.UnixMilli()})
}

// MakeNodeCert signs the node key with the offline root (purpose node-cert).
func MakeNodeCert(root sign.Signer, nodeID string, nodeKey ed25519.PublicKey, fingerprint []byte, notAfter time.Time) (*signv1.Signed, error) {
	return sign.SignMessage(sign.PurposeNodeCert, &signv1.NodeCert{Version: 1, NodeId: nodeID, NodePubkey: nodeKey,
		NetworkFingerprint: fingerprint, NotAfterMs: notAfter.UnixMilli()}, root)
}

// EncodeText returns the text of a QR code or a join file: MGJ1:<base45>.
func EncodeText(sd *signv1.SignedDescriptor) (string, error) {
	b, err := proto.Marshal(sd)
	if err != nil {
		return "", err
	}
	return TextPrefix + base45Encode(b), nil
}

// EncodeLink returns the join link https://<host>/j#v1.<base64url>. The descriptor is in the fragment, which the
// browser does not send (plans/03).
func EncodeLink(host string, sd *signv1.SignedDescriptor) (string, error) {
	b, err := proto.Marshal(sd)
	if err != nil {
		return "", err
	}
	return "https://" + host + linkPath + base64.RawURLEncoding.EncodeToString(b), nil
}

// Invitation returns the content of the QR code and of the link of an invitation (plan 40 §3.5, question 273). text is
// the MGJ1 text of the descriptor; edge is the URL of the network at an edge (the public URL of the attachment, for
// example https://join.example.org/n/prod; empty: no edge). With an edge: a descriptor with a token gives the join link
// at the root of the edge (https://join.example.org/j#v1.…; the token stays in the fragment: the edge never sees it,
// ADR-0019), a descriptor without a token the invitation link of the network (https://join.example.org/n/prod/j).
// Without an edge: the MGJ1 text.
func Invitation(text, edge string) (string, error) {
	sd, err := Parse(text)
	if err != nil {
		return "", err
	}
	d, err := Peek(sd)
	if err != nil {
		return "", err
	}
	edge = strings.TrimRight(edge, "/")
	if edge == "" {
		return EncodeText(sd)
	}
	if !strings.HasPrefix(edge, "https://") {
		return "", errors.New("joindesc: the URL of the edge is not https")
	}
	if sd.GetToken() == "" && d.GetToken() == "" {
		return edge + "/j", nil
	}
	root := edge
	if i := strings.LastIndex(edge, "/n/"); i > len("https://") {
		root = edge[:i]
	}
	b, err := proto.Marshal(sd)
	if err != nil {
		return "", err
	}
	return root + linkPath + base64.RawURLEncoding.EncodeToString(b), nil
}

// Parse reads a descriptor from MGJ1 text (also the content of a join file) or from a join link. The result is
// not verified.
func Parse(s string) (*signv1.SignedDescriptor, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxText {
		return nil, ErrFormat
	}
	var raw []byte
	var err error
	switch {
	case strings.HasPrefix(s, TextPrefix):
		raw, err = base45Decode(s[len(TextPrefix):])
	case strings.HasPrefix(s, "https://") && strings.Contains(s, linkPath):
		raw, err = base64.RawURLEncoding.DecodeString(s[strings.Index(s, linkPath)+len(linkPath):])
	default:
		return nil, ErrFormat
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	sd := &signv1.SignedDescriptor{}
	if err := proto.Unmarshal(raw, sd); err != nil || sd.GetBody() == nil {
		return nil, ErrFormat
	}
	return sd, nil
}

// Peek returns the content of a descriptor without verification. The client uses it only to find the endpoints,
// the pins and the fingerprint, to get the manifest chain. Before an enrollment, it calls Verify.
func Peek(sd *signv1.SignedDescriptor) (*signv1.Descriptor, error) {
	d := &signv1.Descriptor{}
	if err := proto.Unmarshal(sd.GetBody().GetBody(), d); err != nil || d.GetVersion() != 1 {
		return nil, ErrFormat
	}
	return d, nil
}

// Verified is a verified descriptor.
type Verified struct {
	Descriptor *signv1.Descriptor
	// RootKey is the offline root that confirmed the issuer node (nil without a root). The confirmation screen
	// shows it (plans/13).
	RootKey ed25519.PublicKey
	// Token is the token value (outside the signature, checked against the signed hash; or of an older descriptor).
	Token string
}

// Verify checks the descriptor against the chain. The caller made the chain with manifest.New and the fingerprint
// of the descriptor, and appended the later manifests.
func Verify(sd *signv1.SignedDescriptor, chain *manifest.Chain, now time.Time) (*Verified, error) {
	d, err := Peek(sd)
	if err != nil {
		return nil, err
	}
	first := chain.Signed(0)
	if len(first) == 0 || !bytes.Equal(manifest.Fingerprint(first[0]), d.GetNetworkFingerprint()) {
		return nil, fmt.Errorf("%w: the chain is for another network", ErrInvalid)
	}
	m := chain.Current()
	var issuer *signv1.ManifestNode
	for _, n := range m.GetNodes() {
		if n.GetId() == d.GetIssuerNodeId() {
			issuer = n
		}
	}
	if issuer == nil {
		return nil, fmt.Errorf("%w: the issuer %q is not a node of the network", ErrInvalid, d.GetIssuerNodeId())
	}
	nodeKey := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: issuer.GetApiPubkey()}
	if err := sign.VerifyAll(sign.PurposeDescriptor, sd.GetBody(), nodeKey); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if now.UnixMilli() >= d.GetExpiresMs() {
		return nil, ErrExpired
	}
	v := &Verified{Descriptor: d, Token: d.GetToken()} // an older descriptor: the value in the signed body
	if len(d.GetTokenHash()) > 0 {
		if !bytes.Equal(TokenHash(sd.GetToken()), d.GetTokenHash()) {
			return nil, fmt.Errorf("%w: the token does not match the descriptor", ErrInvalid)
		}
		v.Token = sd.GetToken()
	}
	if root := m.GetRootPubkey(); len(root) > 0 {
		nc := &signv1.NodeCert{}
		rootKey := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: root}
		check := func(s *signv1.Signed) error { return sign.VerifyAll(sign.PurposeNodeCert, s, rootKey) }
		if err := sign.VerifyAndUnmarshal(sd.GetNodeCert(), check, nc); err != nil {
			return nil, fmt.Errorf("%w: node certificate of the root: %v", ErrInvalid, err)
		}
		if nc.GetNodeId() != issuer.GetId() || !bytes.Equal(nc.GetNodePubkey(), issuer.GetApiPubkey()) ||
			!bytes.Equal(nc.GetNetworkFingerprint(), d.GetNetworkFingerprint()) || now.UnixMilli() >= nc.GetNotAfterMs() {
			return nil, fmt.Errorf("%w: the node certificate does not confirm the issuer", ErrInvalid)
		}
		v.RootKey = root
	}
	return v, nil
}

// TokenPrefix is the prefix of token values (plans/03).
const TokenPrefix = "mgj_"

// WorkloadTokenPrefix is the prefix of the token values of a workload class (plan 73 §12): the library
// libmagrathea-embed enrolls with it, not the agent.
const WorkloadTokenPrefix = "mgw_"

// NewToken returns a new token value: 256 random bits (plans/03: at least 128).
func NewToken(r io.Reader) (string, error) { return newToken(r, TokenPrefix) }

// NewWorkloadToken returns a new token value of a workload class.
func NewWorkloadToken(r io.Reader) (string, error) { return newToken(r, WorkloadTokenPrefix) }

func newToken(r io.Reader, prefix string) (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

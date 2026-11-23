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
	Token        string
	Expires      time.Time
	IssuerNodeID string
}

// Make signs a descriptor with the node key. nodeCert is the NodeCert of the node (nil without an offline root).
func Make(p Params, node sign.Signer, nodeCert *signv1.Signed) (*signv1.SignedDescriptor, error) {
	d := &signv1.Descriptor{Version: 1, NetworkName: p.NetworkName, NetworkFingerprint: p.Fingerprint,
		Endpoints: p.Endpoints, Pins: p.Pins, Token: p.Token, ExpiresMs: p.Expires.UnixMilli(), IssuerNodeId: p.IssuerNodeID}
	signed, err := sign.SignMessage(sign.PurposeDescriptor, d, node)
	if err != nil {
		return nil, err
	}
	return &signv1.SignedDescriptor{Body: signed, NodeCert: nodeCert}, nil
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
	v := &Verified{Descriptor: d}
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

// NewToken returns a new token value: 256 random bits (plans/03: at least 128).
func NewToken(r io.Reader) (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

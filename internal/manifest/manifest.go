// Package manifest implements the cluster manifest chain (plans/16, ADR-0027): a linear chain of signed
// manifests. Version 1 is the trust anchor (its body hash is the network fingerprint). Each later version is
// signed by the offline root of the previous manifest if it has one, else by a majority of its voters. The
// signatures are verified with the keys of the previous manifest before the new body is parsed.
package manifest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Errors of the chain.
var (
	ErrFingerprint = errors.New("manifest: version 1 does not match the network fingerprint")
	ErrSequence    = errors.New("manifest: not the next version of the chain")
	ErrInvalid     = errors.New("manifest: invalid content")
)

// Fingerprint returns the network fingerprint: SHA-256 of the body of manifest version 1.
func Fingerprint(v1 *signv1.Signed) []byte {
	sum := sha256.Sum256(v1.GetBody())
	return sum[:]
}

// Chain is a verified manifest chain. The zero value is not usable; use New.
type Chain struct {
	signed []*signv1.Signed
	parsed []*signv1.Manifest
}

// New verifies manifest version 1 against the network fingerprint (from the join descriptor) and starts a chain.
// Version 1 must also be signed as a later version would be: by its root, or by a majority of its own voters.
func New(v1 *signv1.Signed, fingerprint []byte) (*Chain, error) {
	if v1 == nil || !bytes.Equal(Fingerprint(v1), fingerprint) {
		return nil, ErrFingerprint
	}
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(v1.GetBody(), m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if m.GetVersion() != 1 || len(m.GetPrevHash()) != 0 {
		return nil, fmt.Errorf("%w: first manifest must be version 1 without prev_hash", ErrInvalid)
	}
	if err := validate(m, nil); err != nil {
		return nil, err
	}
	if err := verifyBy(m, v1); err != nil {
		return nil, err
	}
	return &Chain{signed: []*signv1.Signed{v1}, parsed: []*signv1.Manifest{m}}, nil
}

// Append verifies the next manifest and adds it to the chain.
func (c *Chain) Append(next *signv1.Signed) error {
	// Verify with the keys of the current manifest before parsing (plans/16).
	if err := verifyBy(c.Current(), next); err != nil {
		return err
	}
	m, err := c.CheckNext(next)
	if err != nil {
		return err
	}
	// A new root signs too: the proof that the key exists and is the intended one (ADR-0044, the rotation).
	if r := m.GetRootPubkey(); len(r) > 0 && !bytes.Equal(r, c.Current().GetRootPubkey()) {
		if err := sign.VerifyAll(sign.PurposeManifest, next, ed25519Key(r)); err != nil {
			return fmt.Errorf("manifest: the new root must sign it: %w", err)
		}
	}
	c.signed = append(c.signed, next)
	c.parsed = append(c.parsed, m)
	return nil
}

// CheckNext parses the next manifest and checks its content and its place in the chain, without its signatures.
// Use it only for a body from an authenticated source (the FSM: a signed change set, plans/23); a client verifies
// the signatures first (Append).
func (c *Chain) CheckNext(next *signv1.Signed) (*signv1.Manifest, error) {
	cur := c.Current()
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(next.GetBody(), m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	prev := sha256.Sum256(c.signed[len(c.signed)-1].GetBody())
	if m.GetVersion() != cur.GetVersion()+1 || !bytes.Equal(m.GetPrevHash(), prev[:]) {
		return nil, ErrSequence
	}
	if err := validate(m, cur); err != nil {
		return nil, err
	}
	return m, nil
}

// Current returns the newest manifest.
func (c *Chain) Current() *signv1.Manifest { return c.parsed[len(c.parsed)-1] }

// Signed returns the signed manifests from version since+1 (for GetManifests).
func (c *Chain) Signed(since uint64) []*signv1.Signed {
	if since >= uint64(len(c.signed)) {
		return nil
	}
	return c.signed[since:]
}

// CABundlePEM returns the CA bundle of the current manifest (plans/16): the CA certificates of all nodes.
func (c *Chain) CABundlePEM() []byte { return BundlePEM(c.Current()) }

// BundlePEM returns the CA bundle of m: the CAs of each node (NodeCAs).
func BundlePEM(m *signv1.Manifest) []byte {
	var b bytes.Buffer
	for _, n := range m.GetNodes() {
		for _, ca := range NodeCAs(n) {
			b.Write(ca)
		}
	}
	return b.Bytes()
}

// RotationEdit is the edit of the manifest for the rotation of the CA of the node id to the CA next (ADR-0047): the
// next CA, when there is one, becomes the current CA, and next becomes the next CA.
func RotationEdit(id string, next []byte) func(*signv1.Manifest) {
	return func(m *signv1.Manifest) {
		for _, n := range m.GetNodes() {
			if n.GetId() == id {
				if len(n.GetNextCaCertificate()) > 0 {
					n.CaCertificate = n.GetNextCaCertificate()
				}
				n.NextCaCertificate = next
			}
		}
	}
}

// KeysEdit is the edit of the manifest for new keys of the node id (F11c, ADR-0048): the node key, its TLS pin and
// the vote key.
func KeysEdit(id string, api, tlsPin, vote []byte) func(*signv1.Manifest) {
	return func(m *signv1.Manifest) {
		for _, n := range m.GetNodes() {
			if n.GetId() == id {
				n.ApiPubkey, n.TlsSpkiHash, n.VotePubkey = api, tlsPin, vote
			}
		}
	}
}

// NodeCAs returns the CA certificates (PEM) of a node: the current one, and the next one during a rotation
// (ADR-0047). An expired CA stays until the next rotation; Nebula ignores it.
func NodeCAs(n *signv1.ManifestNode) [][]byte {
	out := [][]byte{n.GetCaCertificate()}
	if len(n.GetNextCaCertificate()) > 0 {
		out = append(out, n.GetNextCaCertificate())
	}
	return out
}

// Voters returns the keys with which the voters of m vote (ADR-0048): the vote key, or the node key of a voter
// without one.
func Voters(m *signv1.Manifest) []sign.PublicKey {
	var keys []sign.PublicKey
	for _, n := range m.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			keys = append(keys, ed25519Key(VoteKey(n)))
		}
	}
	return keys
}

// VoteKey returns the key with which the node n votes: its vote key, else its node key.
func VoteKey(n *signv1.ManifestNode) []byte {
	if len(n.GetVotePubkey()) > 0 {
		return n.GetVotePubkey()
	}
	return n.GetApiPubkey()
}

// VoterIdentities returns the node keys (the identity keys) of the voters of m: the freshness statements (ADR-0043,
// ADR-0048).
func VoterIdentities(m *signv1.Manifest) []sign.PublicKey {
	var keys []sign.PublicKey
	for _, n := range m.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			keys = append(keys, ed25519Key(n.GetApiPubkey()))
		}
	}
	return keys
}

func ed25519Key(b []byte) sign.PublicKey {
	return sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: b}
}

// verifyBy checks that s is signed as the manifest by (the previous manifest, or itself for version 1) requires.
func verifyBy(by *signv1.Manifest, s *signv1.Signed) error {
	if root := by.GetRootPubkey(); len(root) > 0 {
		return sign.VerifyAll(sign.PurposeManifest, s, ed25519Key(root))
	}
	voters := Voters(by)
	return sign.VerifyThreshold(sign.PurposeManifest, s, voters, sign.Majority(len(voters)))
}

// validate checks the content of m; prev is the previous manifest (nil for version 1).
func validate(m, prev *signv1.Manifest) error {
	if m.GetNetworkId() == "" {
		return fmt.Errorf("%w: no network ID", ErrInvalid)
	}
	if prev != nil && m.GetNetworkId() != prev.GetNetworkId() {
		return fmt.Errorf("%w: network ID changed", ErrInvalid)
	}
	if r := m.GetRootPubkey(); len(r) != 0 && len(r) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: root key size", ErrInvalid)
	}
	ids := map[string]bool{}
	voters := 0
	for _, n := range m.GetNodes() {
		if n.GetId() == "" || ids[n.GetId()] {
			return fmt.Errorf("%w: node ID missing or not unique", ErrInvalid)
		}
		ids[n.GetId()] = true
		if len(n.GetApiPubkey()) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: node %s: API key size", ErrInvalid, n.GetId())
		}
		if v := n.GetVotePubkey(); len(v) != 0 && (len(v) != ed25519.PublicKeySize || bytes.Equal(v, n.GetApiPubkey())) {
			return fmt.Errorf("%w: node %s: the vote key", ErrInvalid, n.GetId())
		}
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			voters++
		} else if n.GetRole() != signv1.ManifestNode_ROLE_NONVOTER {
			return fmt.Errorf("%w: node %s: role", ErrInvalid, n.GetId())
		}
	}
	if voters == 0 {
		return fmt.Errorf("%w: no voter", ErrInvalid)
	}
	return nil
}

// Next returns the body of the manifest after the current one: m with version and prev_hash set.
// The caller signs it with sign.Sign(sign.PurposeManifest, body, signers...).
func (c *Chain) Next(m *signv1.Manifest) ([]byte, error) {
	m = proto.Clone(m).(*signv1.Manifest)
	prev := sha256.Sum256(c.signed[len(c.signed)-1].GetBody())
	m.Version = c.Current().GetVersion() + 1
	m.PrevHash = prev[:]
	return proto.MarshalOptions{Deterministic: true}.Marshal(m)
}

// First returns the body of manifest version 1.
func First(m *signv1.Manifest) ([]byte, error) {
	m = proto.Clone(m).(*signv1.Manifest)
	m.Version = 1
	m.PrevHash = nil
	return proto.MarshalOptions{Deterministic: true}.Marshal(m)
}

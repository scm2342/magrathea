// Package signer is the access of a server node to its keys (F12 of the security review, ADR-0049): signers that
// sign only the fixed purposes of each key. The signer process `magrathea signer` has the keys and uses this
// package; the server node gets the signatures through its socket.
package signer

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// NodePurposes are the purposes of the node key: its commands and seals, the join descriptors and requests, the
// sessions, the freshness statements, the attestations, the passkey and OIDC challenges, the revocations without
// quorum, the manifests and the entitlements (for a voter without a vote key, ADR-0048, ADR-0052), and the signed
// requests and the bundles of the relay to the edge (plan 32 §4.3), the headers of the backup files (plan 44 §3.7),
// the statements of the credential key (ADR-0078), of the attachments (plan 60 §3.4) and of the sessions of the
// admins (plan 65 §5), and the keys of a WireGuard bridge of the node (plan 58 §9: the state machine accepts them only
// from the host node itself). Not the statements of Kubernetes tokens (S-331, S-333): only AttestK8s makes them, after
// the check of the guard.
var NodePurposes = []sign.Purpose{sign.PurposeRaftCommand, sign.PurposeRaftEnvelope, sign.PurposeDescriptor,
	sign.PurposeSession, sign.PurposeFreshness, sign.PurposeAttestation, sign.PurposeWebAuthn, sign.PurposeNodeJoin,
	sign.PurposeRevokeLocal, sign.PurposeManifest, sign.PurposeNodeKeys, sign.PurposeEntitlement, sign.PurposeOidc,
	sign.PurposeRequest, sign.PurposeEdgeBundle, sign.PurposeBackupFile, sign.PurposeCredentialKey,
	sign.PurposeAttachments, sign.PurposeAdminSession, sign.PurposeWireGuardBridge}

// VotePurposes are the purposes of the vote key (ADR-0048): the manifests, the proof of a new vote key, the
// entitlements (ADR-0052), and the statements of the device keys (plan 79 §4.11).
var VotePurposes = []sign.Purpose{sign.PurposeManifest, sign.PurposeNodeKeys, sign.PurposeEntitlement,
	sign.PurposeDeviceKey}

// ErrPurpose: the key does not sign the message.
var ErrPurpose = errors.New("signer: the key does not sign this purpose")

// purposeOf returns the purpose of a signed message (sign.Message): "magrathea/v1/<purpose>\0<body>".
func purposeOf(msg []byte) (sign.Purpose, bool) {
	rest, ok := bytes.CutPrefix(msg, []byte("magrathea/v1/"))
	i := bytes.IndexByte(rest, 0)
	if !ok || i <= 0 {
		return "", false
	}
	return sign.Purpose(rest[:i]), true
}

// Limited is a sign.Signer of an Ed25519 key that signs only the allowed purposes.
type Limited struct {
	key     ed25519.PrivateKey
	allowed map[sign.Purpose]bool
}

// NewLimited returns the signer of key for the purposes.
func NewLimited(key ed25519.PrivateKey, purposes []sign.Purpose) *Limited {
	l := &Limited{key: key, allowed: map[sign.Purpose]bool{}}
	for _, p := range purposes {
		l.allowed[p] = true
	}
	return l
}

// NodeSigner is the signer of the node key.
func NodeSigner(key ed25519.PrivateKey) *Limited { return NewLimited(key, NodePurposes) }

// VoteSigner is the signer of the vote key.
func VoteSigner(key ed25519.PrivateKey) *Limited { return NewLimited(key, VotePurposes) }

// Public is sign.Signer.Public.
func (l *Limited) Public() sign.PublicKey {
	return sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: l.key.Public().(ed25519.PublicKey)}
}

// Sign is sign.Signer.Sign: only a message of an allowed purpose.
func (l *Limited) Sign(msg []byte) ([]byte, error) {
	p, ok := purposeOf(msg)
	if !ok || !l.allowed[p] {
		return nil, fmt.Errorf("%w: %q", ErrPurpose, p)
	}
	return ed25519.Sign(l.key, msg), nil
}

// tlsContexts are the content of a TLS 1.3 CertificateVerify (RFC 8446, 4.4.3) before the transcript hash.
var tlsContexts = [][]byte{
	append(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00")...),
	append(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, client CertificateVerify\x00")...),
}

// Handshake is the crypto.Signer of the node key for TLS 1.3 handshakes (the self-signed certificate of ADR-0048):
// it signs only the content of a CertificateVerify.
type Handshake struct{ key ed25519.PrivateKey }

// HandshakeSigner returns the TLS signer of the node key.
func HandshakeSigner(key ed25519.PrivateKey) *Handshake { return &Handshake{key: key} }

// Public is crypto.Signer.Public.
func (h *Handshake) Public() crypto.PublicKey { return h.key.Public() }

// Sign is crypto.Signer.Sign for Ed25519 (the whole message).
func (h *Handshake) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	for _, c := range tlsContexts {
		if bytes.HasPrefix(msg, c) && len(msg) <= len(c)+64 {
			return ed25519.Sign(h.key, msg), nil
		}
	}
	return nil, fmt.Errorf("%w: not a TLS 1.3 CertificateVerify", ErrPurpose)
}

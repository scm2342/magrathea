// Package sign implements the signatures of plans/16-wire-formats.md:
// one signed object = body bytes + signatures; each signature covers "magrathea/v1/<purpose>\x00<body>";
// the receiver verifies the exact body bytes first and parses them only after that.
package sign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// Purpose separates the signature domains. A signature for one purpose is never valid for another purpose.
type Purpose string

// The purposes of plans/16.
const (
	PurposeRequest     Purpose = "request"
	PurposeRaftCommand Purpose = "raft-command"
	// PurposeRaftEnvelope: the seal of the node that submits a Raft entry (F08 of the security review).
	PurposeRaftEnvelope Purpose = "raft-envelope"
	PurposeChangeSet    Purpose = "change-set"
	PurposeApproval     Purpose = "approval"
	PurposeDescriptor   Purpose = "descriptor"
	PurposeNodeCert     Purpose = "node-cert"
	PurposeNodeKeys     Purpose = "node-keys" // the new keys of a node (F11c, ADR-0048)
	PurposeManifest     Purpose = "manifest"
	PurposeSession      Purpose = "session"
	PurposeRotate       Purpose = "rotate"
	PurposeDebugAnswer  Purpose = "debug-answer"
	PurposeDebugSession Purpose = "debug-session"      // the debug session of a device, signed by it (release 0.17)
	PurposeEntitlement  Purpose = "entitlement"        // what a signer may issue, signed by a voter (ADR-0052)
	PurposeIssueLog     Purpose = "issue-log"          // a numbered line of the issue log (S-01a)
	PurposeEnroll       Purpose = "enroll"             // proof of possession at enrollment
	PurposeEnrollToken  Purpose = "enroll-token"       // the proof of the token at enrollment (F21)
	PurposeCredential   Purpose = "credential"         // change of the own credentials (plans/13)
	PurposeLogout       Purpose = "logout"             // revocation of the own session (plans/13)
	PurposeBreakGlass   Purpose = "break-glass"        // approval of a change set by the offline root (ADR-0035)
	PurposeFreshness    Purpose = "manifest-freshness" // "manifest version N is current at T" of the voters (ADR-0043)
	PurposeNodeJoin     Purpose = "node-join"          // the request of a new server node (plans/23)
	PurposeRevokeLocal  Purpose = "revoke-local"       // a revocation without quorum (plans/07)
	PurposeLeave        Purpose = "device-leave"       // a device leaves its network ("Forget network", plan 41 §2.2)
	PurposeConsent      Purpose = "consent"            // an acceptance or a withdrawal of a document (plan 47 §4.2)
	PurposeWebAuthn     Purpose = "webauthn"           // the challenge of a passkey ceremony, signed by a node (plans/29)
	PurposeOidc         Purpose = "oidc"               // the challenge of an OIDC login, signed by a node (plan 32)
	PurposeEdgeBundle   Purpose = "edge-bundle"        // the public bundle of a network for the edge (plan 32 §4.3)
	PurposeAccessPoll   Purpose = "access-poll"        // the poll of an access request by the device (plan 32 §5.2)
	PurposeAttestation  Purpose = "state-attestation"  // the state hash of a checkpoint (ADR-0042)
	PurposeBackupFile   Purpose = "backup-file"        // the header of a backup file of a node (plan 44 §3.7)
	// PurposeCredentialKey: "the credential key of network N at manifest version V is K" of the voters (ADR-0078).
	PurposeCredentialKey Purpose = "credential-key"
	// PurposeK8sSession and PurposeK8sRequest: the session of the operator of a Kubernetes cluster, signed by the
	// signer of a node only after its check of the token (S-333), and a request of the operator, signed by the key of
	// the session (plan 56 §5.3).
	PurposeK8sSession Purpose = "k8s-session"
	PurposeK8sRequest Purpose = "k8s-request"
	// PurposeK8sEnrollment: the statement of the signer of a node on the enrollment of the proxy of a Kubernetes
	// Service (S-331): its ServiceAccount token was valid for the publication and the keys.
	PurposeK8sEnrollment Purpose = "k8s-enrollment"
	PurposeK8sQuery      Purpose = "k8s-query" // the query of GetCluster of the operator (plan 56 §5.1)
	// PurposeWireGuardBridge: the keys of a WireGuard bridge, signed by its host (plan 58 §9).
	PurposeWireGuardBridge Purpose = "wireguard-bridge"
	// PurposeServiceKeys: the key of the identity of a service of a device, signed by its host (plan 61 §5). The agent
	// signs it only for its own code, not for a request on its socket.
	PurposeServiceKeys Purpose = "service-keys"
	// PurposeServiceRequest: a host publishes, changes or removes a service of its own (plan 61 §4.3). The agent signs
	// it only for its own code.
	PurposeServiceRequest Purpose = "service-request"
	// PurposeAttachments: "the document versions with attachments of network N at manifest version V are the set S,
	// at hour T" of the voters (plan 60 §3.4).
	PurposeAttachments Purpose = "attachments"
	// PurposeAdminSession: "the session of an admin on device D that started at S, with the end, the scopes and the
	// MCP flag, under the version H of the debug grant, is open at hour T" of the voters (plan 65 §5, question 561).
	PurposeAdminSession Purpose = "admin-session"
	// PurposeServiceIDKey: the statement ServiceIdKey of the signer of a node: the signing key of the proxy of a
	// Kubernetes Service, for the identity of the caller (plan 66 §5).
	PurposeServiceIDKey Purpose = "serviceid-key"
	// PurposeServiceID: the signed bytes of the TLV 0xE1, signed by the proxy with the key of its ServiceIdKey (plan
	// 66 §5).
	PurposeServiceID Purpose = "serviceid"
	// PurposeWorkloadEnroll: the WorkloadEnrollBody of an instance of a workload class, signed by its signing key
	// (plan 73 §3). PurposeWorkloadToken: the same body, signed by the key from the value of the class token.
	PurposeWorkloadEnroll Purpose = "workload-enroll"
	PurposeWorkloadToken  Purpose = "workload-token"
	// PurposeGatekeeperVerdict: a batch of verdicts of a gatekeeper, signed by the key of the gatekeeper (plan 79 §4.3).
	PurposeGatekeeperVerdict Purpose = "gatekeeper-verdict"
	// PurposeDeviceKey: "the device D has the signing key K with the key epoch E" of a voter (DeviceKeyStatement, plan
	// 79 §4.11), signed by its vote key.
	PurposeDeviceKey Purpose = "device-key"
	// PurposeDeviceProof: the proof of the device ID for another system (DeviceProofBody, plan 79 §4.11), signed by the
	// signing key of the device. The agent signs it only for its local call ProveDevice.
	PurposeDeviceProof Purpose = "device-proof"
)

// Limits against resource exhaustion by large or malformed objects.
const (
	MaxBodySize   = 16 << 20
	MaxSignatures = 64
)

// Message returns the bytes that a signature for purpose p over body covers.
func Message(p Purpose, body []byte) []byte {
	m := make([]byte, 0, len("magrathea/v1/")+len(p)+1+len(body))
	m = append(m, "magrathea/v1/"...)
	m = append(m, p...)
	m = append(m, 0)
	return append(m, body...)
}

// KeyID is the first 16 bytes of the SHA-256 of a public key.
type KeyID [16]byte

func (id KeyID) String() string { return base64.RawURLEncoding.EncodeToString(id[:]) }

// PublicKey is a public signing key: Ed25519 (32 bytes) or ECDSA P-256 (uncompressed point, 65 bytes).
type PublicKey struct {
	Algorithm signv1.Algorithm
	Key       []byte
}

// ID returns the key ID of k.
func (k PublicKey) ID() KeyID {
	sum := sha256.Sum256(k.Key)
	var id KeyID
	copy(id[:], sum[:16])
	return id
}

func (k PublicKey) verify(msg, sig []byte) bool {
	switch k.Algorithm {
	case signv1.Algorithm_ALGORITHM_ED25519:
		return len(k.Key) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(k.Key), msg, sig)
	case signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256:
		pub, err := ecdsa.ParseUncompressedPublicKey(p256(), k.Key)
		if err != nil {
			return false
		}
		sum := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(pub, sum[:], sig)
	default:
		return false
	}
}

// Signer makes signatures with a private key.
type Signer interface {
	Public() PublicKey
	Sign(msg []byte) ([]byte, error)
}

type ed25519Signer struct {
	priv ed25519.PrivateKey
	pub  PublicKey
}

// NewEd25519Signer returns a signer for an Ed25519 private key.
func NewEd25519Signer(priv ed25519.PrivateKey) Signer {
	return &ed25519Signer{
		priv: priv,
		pub:  PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: bytes.Clone(priv.Public().(ed25519.PublicKey))},
	}
}

// GenerateEd25519 makes a new Ed25519 key and returns its signer.
func GenerateEd25519() (Signer, ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return NewEd25519Signer(priv), priv, nil
}

func (s *ed25519Signer) Public() PublicKey               { return s.pub }
func (s *ed25519Signer) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(s.priv, msg), nil }

// BatchSigner signs more messages at once (the detached root: one request for all, ADR-0044).
type BatchSigner interface {
	Signer
	SignAll(msgs [][]byte) ([][]byte, error)
}

// SignBodies signs each body for its purpose with s, in one batch when s is a BatchSigner.
func SignBodies(s Signer, purposes []Purpose, bodies [][]byte) ([]*signv1.Signed, error) {
	msgs := make([][]byte, len(bodies))
	for i := range bodies {
		msgs[i] = Message(purposes[i], bodies[i])
	}
	var sigs [][]byte
	if b, ok := s.(BatchSigner); ok {
		var err error
		if sigs, err = b.SignAll(msgs); err != nil {
			return nil, err
		}
	} else {
		for _, m := range msgs {
			sig, err := s.Sign(m)
			if err != nil {
				return nil, err
			}
			sigs = append(sigs, sig)
		}
	}
	if len(sigs) != len(bodies) {
		return nil, errors.New("sign: wrong number of signatures")
	}
	id := s.Public().ID()
	out := make([]*signv1.Signed, len(bodies))
	for i := range bodies {
		out[i] = &signv1.Signed{Body: bodies[i], Signatures: []*signv1.Signature{{KeyId: id[:], Algorithm: s.Public().Algorithm,
			Signature: sigs[i]}}}
	}
	return out, nil
}

// Sign signs body for purpose p with each signer.
func Sign(p Purpose, body []byte, signers ...Signer) (*signv1.Signed, error) {
	if len(body) > MaxBodySize {
		return nil, ErrTooLarge
	}
	out := &signv1.Signed{Body: bytes.Clone(body)}
	msg := Message(p, body)
	for _, s := range signers {
		sig, err := s.Sign(msg)
		if err != nil {
			return nil, err
		}
		pub := s.Public()
		id := pub.ID()
		out.Signatures = append(out.Signatures, &signv1.Signature{KeyId: id[:], Algorithm: pub.Algorithm, Signature: sig})
	}
	return out, nil
}

// SignMessage serializes msg and signs it.
func SignMessage(p Purpose, msg proto.Message, signers ...Signer) (*signv1.Signed, error) {
	body, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return Sign(p, body, signers...)
}

// Errors of Verify.
var (
	ErrTooLarge          = errors.New("sign: object too large")
	ErrBadSignature      = errors.New("sign: invalid signature of a known key")
	ErrMissingSignatures = errors.New("sign: required signatures missing")
)

// KeySet is a set of public keys, indexed by key ID.
type KeySet map[KeyID]PublicKey

// NewKeySet returns a key set with keys.
func NewKeySet(keys ...PublicKey) KeySet {
	ks := make(KeySet, len(keys))
	for _, k := range keys {
		ks[k.ID()] = k
	}
	return ks
}

// Verify returns the IDs of the keys of ks with a valid signature for purpose p on s, each ID once.
// Signatures of unknown keys are ignored. An invalid signature of a known key is an error: it means a change of
// the body or of the signature.
func Verify(p Purpose, s *signv1.Signed, ks KeySet) ([]KeyID, error) {
	if s == nil {
		return nil, ErrMissingSignatures
	}
	if len(s.GetBody()) > MaxBodySize || len(s.GetSignatures()) > MaxSignatures {
		return nil, ErrTooLarge
	}
	msg := Message(p, s.GetBody())
	seen := make(map[KeyID]bool)
	var ids []KeyID
	for _, sig := range s.GetSignatures() {
		if len(sig.GetKeyId()) != len(KeyID{}) {
			continue
		}
		var id KeyID
		copy(id[:], sig.GetKeyId())
		k, ok := ks[id]
		if !ok {
			continue
		}
		if sig.GetAlgorithm() != k.Algorithm || !k.verify(msg, sig.GetSignature()) {
			return nil, fmt.Errorf("%w: key %s", ErrBadSignature, id)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Filter returns a copy of s with only the valid signatures of the keys of set (S-166): a part of a statement that
// another node gives, before it is merged with other parts. nil: no valid signature.
func Filter(p Purpose, s *signv1.Signed, set []PublicKey) *signv1.Signed {
	if s == nil || len(s.GetBody()) > MaxBodySize || len(s.GetSignatures()) > MaxSignatures {
		return nil
	}
	ks := NewKeySet(set...)
	msg := Message(p, s.GetBody())
	out := &signv1.Signed{Body: s.GetBody()}
	for _, sig := range s.GetSignatures() {
		if len(sig.GetKeyId()) != len(KeyID{}) {
			continue
		}
		var id KeyID
		copy(id[:], sig.GetKeyId())
		if k, ok := ks[id]; ok && sig.GetAlgorithm() == k.Algorithm && k.verify(msg, sig.GetSignature()) {
			out.Signatures = append(out.Signatures, sig)
		}
	}
	if len(out.Signatures) == 0 {
		return nil
	}
	return out
}

// VerifyAll verifies that each key in required signed s.
func VerifyAll(p Purpose, s *signv1.Signed, required ...PublicKey) error {
	if len(required) == 0 {
		return fmt.Errorf("%w: no required keys", ErrMissingSignatures)
	}
	ids, err := Verify(p, s, NewKeySet(required...))
	if err != nil {
		return err
	}
	if len(ids) != len(NewKeySet(required...)) {
		return fmt.Errorf("%w: %d of %d", ErrMissingSignatures, len(ids), len(required))
	}
	return nil
}

// VerifyThreshold verifies that at least n different keys of set signed s.
func VerifyThreshold(p Purpose, s *signv1.Signed, set []PublicKey, n int) error {
	if n < 1 {
		return fmt.Errorf("%w: threshold %d", ErrMissingSignatures, n)
	}
	ids, err := Verify(p, s, NewKeySet(set...))
	if err != nil {
		return err
	}
	if len(ids) < n {
		return fmt.Errorf("%w: %d of %d", ErrMissingSignatures, len(ids), n)
	}
	return nil
}

// Majority returns the number of signatures that is a majority of n voters.
func Majority(n int) int { return n/2 + 1 }

// VerifyAndUnmarshal verifies s with check (for example, a closure over VerifyAll), and parses the body into
// msg only after a successful verification.
func VerifyAndUnmarshal(s *signv1.Signed, check func(*signv1.Signed) error, msg proto.Message) error {
	if err := check(s); err != nil {
		return err
	}
	return proto.Unmarshal(s.GetBody(), msg)
}

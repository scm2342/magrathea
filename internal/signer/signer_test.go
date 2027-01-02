package signer

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/scm2342/magrathea/internal/sign"
)

// TestPurposes (F12 of plan 30, ADR-0049): the node key signs only the purposes of a node; the vote key only
// manifests; a message without the prefix of Magrathea is refused.
func TestPurposes(t *testing.T) {
	_, nk, _ := ed25519.GenerateKey(rand.Reader)
	_, vk, _ := ed25519.GenerateKey(rand.Reader)
	node, vote := NodeSigner(nk), VoteSigner(vk)
	for _, c := range []struct {
		s  sign.Signer
		p  sign.Purpose
		ok bool
	}{
		{node, sign.PurposeRaftCommand, true}, {node, sign.PurposeSession, true}, {node, sign.PurposeAttestation, true},
		{node, sign.PurposeChangeSet, false}, {node, sign.PurposeApproval, false}, {node, sign.PurposeBreakGlass, false},
		{node, sign.PurposeEnroll, false}, {vote, sign.PurposeManifest, true}, {vote, sign.PurposeRaftCommand, false},
		{vote, sign.PurposeEntitlement, true}, {node, sign.PurposeEntitlement, true}, // ADR-0052
		{node, sign.PurposeK8sSession, false}, {node, sign.PurposeK8sEnrollment, false}, // S-331, S-333: only AttestK8s
		{node, sign.PurposeK8sRequest, false}, // plan 56
		// Plan 79 §4.11: only the vote key signs a statement of a device key; no key of a node signs a device proof.
		{vote, sign.PurposeDeviceKey, true}, {node, sign.PurposeDeviceKey, false}, {node, sign.PurposeDeviceProof, false},
		{vote, sign.PurposeDeviceProof, false},
	} {
		sig, err := c.s.Sign(sign.Message(c.p, []byte("body")))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.p, err)
		}
		if err == nil && !ed25519.Verify(ed25519.PublicKey(c.s.Public().Key), sign.Message(c.p, []byte("body")), sig) {
			t.Errorf("%s: a wrong signature", c.p)
		}
	}
	if _, err := node.Sign([]byte("anything else")); err == nil {
		t.Error("signed a message without the prefix")
	}
}

// TestHandshake: the TLS signer signs only the TLS 1.3 CertificateVerify content.
func TestHandshake(t *testing.T) {
	_, nk, _ := ed25519.GenerateKey(rand.Reader)
	h := HandshakeSigner(nk)
	cv := append(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00")...)
	cv = append(cv, make([]byte, 32)...)
	if _, err := h.Sign(rand.Reader, cv, crypto.Hash(0)); err != nil {
		t.Errorf("CertificateVerify: %v", err)
	}
	if _, err := h.Sign(rand.Reader, sign.Message(sign.PurposeRaftCommand, []byte("x")), crypto.Hash(0)); err == nil {
		t.Error("the TLS signer signed a message of Magrathea")
	}
	if !bytes.Equal(h.Public().(ed25519.PublicKey), nk.Public().(ed25519.PublicKey)) {
		t.Error("public key")
	}
}

// TestNodeKeySignsStatements: the node key signs the statements of the voters (plan 60 §3.4, ADR-0078, plan 65
// §5); without the purpose, a server node makes no statement of the attachments or of the sessions of the admins.
func TestNodeKeySignsStatements(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	node := NewLimited(key, NodePurposes)
	for _, p := range []sign.Purpose{sign.PurposeCredentialKey, sign.PurposeAttachments,
		sign.PurposeAdminSession} {
		if _, err := sign.Sign(p, []byte("statement"), node); err != nil {
			t.Errorf("the node key does not sign %s: %v", p, err)
		}
	}
}

package signer

import (
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// Keys are the keys of a server node: Local (in the process) or Client (the signer process, ADR-0049).
type Keys interface {
	// Node is the signer of the node key; Vote the signer of the vote key, or nil without one.
	Node() sign.Signer
	Vote() sign.Signer
	// CertKeys makes the certificates of the identity key (ADR-0048).
	CertKeys() tlspin.CertKeys
	// CurrentCA is the CA of the files, before the state has a manifest.
	CurrentCA() (pki.Issuer, error)
	// SyncCAs moves the CA files to the CAs of the node in the manifest (ADR-0047).
	SyncCAs(currentPEM, nextPEM []byte) (current, next pki.Issuer, moved []string, err error)
	// ProposedCA returns the proposed CA, a new one when there is none (or it expired).
	ProposedCA(name string, lifetime time.Duration, now time.Time) (pki.Issuer, error)
	// NextKeys returns the signers of the next keys of a rotation (F11c); with create, it makes them.
	NextKeys(create bool) (node, vote sign.Signer, err error)
	// SyncKeys switches to the next keys when the manifest has them; it reports a switch.
	SyncKeys(api, vote []byte, now time.Time) (bool, error)
	// AttestK8s signs a statement of a Kubernetes ServiceAccount token with the node key (S-331, S-333): the signer
	// process checks it first; Local (the keys in the process, without a guard) signs it.
	AttestK8s(r *signerv1.AttestK8SRequest) (*signv1.Signed, error)
	// SignServiceIDKey signs a statement ServiceIdKey (plan 66 §5) with the node key: Local without a guard; the signer
	// process only with a certificate (Issue), so its Client refuses it.
	SignServiceIDKey(st *signv1.ServiceIdKey) (*signv1.Signed, error)
}

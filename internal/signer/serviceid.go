package signer

// The statement ServiceIdKey (plan 66 §5, ADR-0097): with each certificate of the proxy of a Kubernetes publication,
// the signer signs with the node key (purpose serviceid-key) that the signing key of the proxy speaks for the field
// service until the end of that certificate. Only under the guard of the certificate (ADR-0052): the entitlement that
// the voters signed has the Nebula key and the signing key (the device of the proxy, a renewal), or the token of the
// enrollment was used for this Nebula key and this signing key (the publication, kind k8s-proxy). The same statement
// goes with the certificate of a service of a device that has a signing key (plan 71 §3, kind device-service).

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// errNoStatement is the reason of a certificate without a statement.
var errNoStatement = errors.New("signer: no statement of the signing key")

// serviceIDPurposes is the purpose of the statement: not in NodePurposes, so that the Sign of the socket can not make
// it.
var serviceIDPurposes = []sign.Purpose{sign.PurposeServiceIDKey}

// proxyKeys returns the keys that a token of a proxy is bound to (plan 56 §5.2): the Nebula key and, for the statement
// of plan 66 §5, the signing key. The enrollment statement (AttestK8s) and the certificate use the same binding.
func proxyKeys(nebula, signing []byte) []byte {
	return k8sBind("proxy", append(append(append([]byte{}, nebula...), 0), signing...))
}

// serviceID checks the request of the statement against the guard and returns the statement for a certificate with
// the lifetime from notBefore to notAfter. The certificate itself passed check before.
func (g *guard) serviceID(r *signerv1.IssueRequest, notBefore, notAfter time.Time) (*signv1.ServiceIdKey, error) {
	sr := r.GetServiceid()
	refuse := func(why string) error { return fmt.Errorf("%w: %s", errNoStatement, why) }
	switch {
	case sr == nil:
		return nil, refuse("not requested")
	case len(sr.GetSigningPubkey()) != ed25519.PublicKeySize:
		return nil, refuse("not an Ed25519 signing key")
	case sr.GetService() == "" || sr.GetPublicationId() == "":
		return nil, refuse("no field service or no publication")
	case r.GetKind() != statemodel.KindK8sProxy && r.GetKind() != "operational":
		return nil, refuse("not the certificate of a proxy")
	}
	_, m, keys, err := g.voters(r.GetManifests())
	if err != nil {
		return nil, err
	}
	self := g.self(m)
	if self == "" {
		return nil, refuse("this node is not in the newest manifest")
	}
	if keys != nil {
		now := g.now().UnixMilli()
		e := agreed(r.GetEntitlements(), keys, m.GetNetworkId(), r.GetSubjectId(), now)
		switch {
		case e == nil:
			return nil, refuse("no entitlement of a majority of the voters")
		case r.GetKind() == statemodel.KindK8sProxy:
			// The token was used for this Nebula key and this signing key (checkK8sProxy, proxyKeys).
			if e.GetKind() != statemodel.KindK8sProxy || e.GetK8SService() != sr.GetService() ||
				r.GetSubjectId() != sr.GetPublicationId() {
				return nil, refuse("the entitlement of the publication has not this field service")
			}
		default:
			// The device of a proxy (plan 66), or the identity of a service of a device (plan 71 §3): the statement names
			// this identity. The field service of the entitlement has the name of the host.
			if e.GetKind() != "" && (e.GetKind() != statemodel.KindDeviceService ||
				sr.GetPublicationId() != r.GetSubjectId()) || !e.GetOperational() || !bytes.Equal(e.GetNebulaPubkey(), r.GetPublicKey()) ||
				!bytes.Equal(e.GetSigningPubkey(), sr.GetSigningPubkey()) || e.GetK8SService() != sr.GetService() ||
				e.GetK8SPublicationId() != sr.GetPublicationId() {
				return nil, refuse("the entitlement of the device has not these keys, this field service and this " +
					"publication or identity")
			}
		}
	}
	return &signv1.ServiceIdKey{Version: 1, NetworkId: m.GetNetworkId(), NodeId: self, Service: sr.GetService(),
		SigningPubkey: sr.GetSigningPubkey(), NebulaPubkey: r.GetPublicKey(), NotBeforeMs: notBefore.UnixMilli(),
		NotAfterMs: notAfter.UnixMilli(), PublicationId: sr.GetPublicationId(), TimeMs: g.now().UnixMilli()}, nil
}

// SignServiceIDKey signs a statement ServiceIdKey with the node key without a guard: the keys of a lab or a test are in
// the server process (the server node calls it only without the signer process).
func (l *Local) SignServiceIDKey(st *signv1.ServiceIdKey) (*signv1.Signed, error) {
	l.mu.Lock()
	key := l.node
	l.mu.Unlock()
	return sign.SignMessage(sign.PurposeServiceIDKey, st, NewLimited(key, serviceIDPurposes))
}

// SignServiceIDKey of the signer process: it signs a statement only with a certificate (Issue).
func (c *Client) SignServiceIDKey(*signv1.ServiceIdKey) (*signv1.Signed, error) {
	return nil, errors.New("signer: the signer process signs a statement only with a certificate")
}

// NewLocalServiceIDKey returns SignServiceIDKey without a guard for a node key in the server process (the tests).
func NewLocalServiceIDKey(key ed25519.PrivateKey) func(*signv1.ServiceIdKey) (*signv1.Signed, error) {
	return func(st *signv1.ServiceIdKey) (*signv1.Signed, error) {
		return sign.SignMessage(sign.PurposeServiceIDKey, st, NewLimited(key, serviceIDPurposes))
	}
}

// statementLine is the line of the issue log for a statement (after the line of its certificate).
type statementLine struct {
	TimeMs      int64  `json:"time_ms"`
	Kind        string `json:"kind"` // serviceid-key
	Fingerprint string `json:"fingerprint"`
	Seq         uint64 `json:"seq,omitempty"` // the number of the line of the certificate
	Service     string `json:"service"`
	Publication string `json:"publication"`
	SigningKey  string `json:"signing_key"` // hex
	NotAfterMs  int64  `json:"not_after_ms"`
}

// workloadKeys returns the keys that a ServiceAccount token of an instance of a workload class is bound to (plan 73
// §13 d3): another kind than the proxy, so that one token never enrolls a proxy and an instance.
func workloadKeys(nebula, signing []byte) []byte {
	return k8sBind("workload", append(append(append([]byte{}, nebula...), 0), signing...))
}

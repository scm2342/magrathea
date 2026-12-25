package server

// The statement ServiceIdKey of the proxy of a Kubernetes publication (plan 66 §5): with each certificate of the
// proxy (the enrollment and each renewal), the node key says that the signing key of the proxy speaks for its field
// service until the end of that certificate. The signer process signs it only under its guard (ADR-0052); a node
// without a signer process (the key files of a lab, the tests) signs it here.

import (
	"context"
	"crypto/ed25519"
	"slices"

	"github.com/slackhq/nebula/cert"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// serviceIDRequest returns the request of the statement for the operational certificate of a device: nil when the
// device is not the proxy of a publication, the gate k8s/identity is not enabled (the entitlement has no field
// service then), or no namespace entry permits the identity for the publication.
func (s *Server) serviceIDRequest(ctx context.Context, device string) (*pki.ServiceIDRequest, error) {
	var n int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM k8s_proxies WHERE device_id = ?`, device).
		Scan(&n); err != nil || n == 0 {
		return nil, err
	}
	e, err := statemodel.Entitlement(ctx, s.cfg.State, device)
	if err != nil || e.GetK8SService() == "" {
		return nil, err
	}
	if ok, err := s.identityPermitted(ctx, e.GetK8SPublicationId()); err != nil || !ok {
		return nil, err
	}
	return &pki.ServiceIDRequest{SigningPubkey: e.GetSigningPubkey(), Service: e.GetK8SService(),
		PublicationID: e.GetK8SPublicationId()}, nil
}

// identityPermitted reports whether a namespace entry permits the identity of the caller (identity=, set by an admin)
// for the publication. S-529 (SR-2026-12-25): only then does the proxy get the statement ServiceIdKey; when the admin
// permits it later, the next certificate of the proxy has it.
func (s *Server) identityPermitted(ctx context.Context, publication string) (bool, error) {
	nw, err := s.network(ctx)
	if err != nil {
		return false, err
	}
	pubs, err := fsm.K8sIdentityPublications(ctx, s.cfg.State, nw.id)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(pubs, func(p fsm.K8sIdentityPub) bool { return p.ID == publication }), nil
}

// serviceIDKey returns the statement of the certificate c of the Nebula key: the one of the signer process, or
// (without a guard) one that this node signs. nil: no statement (the certificate goes without it; the proxy writes
// no signed identity until it has one).
func (s *Server) serviceIDKey(ctx context.Context, p *pki.Proof, c cert.Certificate, nebula []byte) *signv1.Signed {
	r := p.ServiceID
	switch {
	case r == nil || r.Service == "":
		return nil
	case p.ServiceIDKey != nil:
		return p.ServiceIDKey
	case s.cfg.Guarded:
		s.log.Warn("the signer did not sign the statement of the signing key of a proxy", "service", r.Service,
			"reason", p.ServiceIDRefused)
		return nil
	case len(r.SigningPubkey) != ed25519.PublicKeySize:
		return nil
	}
	n, err := s.network(ctx)
	if err != nil {
		s.log.Warn("the statement of the signing key of a proxy", "service", r.Service, "error", err)
		return nil
	}
	sign := s.cfg.ServiceIDKey
	if sign == nil {
		if s.cfg.NodeKey == nil {
			return nil
		}
		sign = signer.NewLocalServiceIDKey(s.cfg.NodeKey)
	}
	st, err := sign(&signv1.ServiceIdKey{Version: 1, NetworkId: n.id, NodeId: s.cfg.NodeID, Service: r.Service,
		SigningPubkey: r.SigningPubkey, NebulaPubkey: nebula, NotBeforeMs: c.NotBefore().UnixMilli(),
		NotAfterMs: c.NotAfter().UnixMilli(), PublicationId: r.PublicationID, TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		s.log.Warn("the statement of the signing key of a proxy", "service", r.Service, "error", err)
		return nil
	}
	return st
}

package k8sproxy

// The identity of the caller for the backend of the Service (plan 66 §4, §5, ADR-0097): with the table of the callers
// in the bundle (ConfigBundle.k8s_identity; only with the permission, the gate, the capability and the annotation),
// the proxy writes the header of the PROXY protocol version 2 with the TLV 0xE0 of the version 2 and its signature
// 0xE1. The rows are not stored in state.pb: after a start from it, each caller is unknown until the first agreed
// configuration (ADR-0002: the secure default).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/netip"
	"runtime"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"google.golang.org/protobuf/proto"
)

// forwarder returns the forwarder of the proxy: the limits of S-339 (the defaults), the identity of the caller and
// the writer of the signed header.
func (p *Proxy) forwarder() *overlayproxy.Forwarder {
	return &overlayproxy.Forwarder{Log: p.log, Caller: p.caller, Writer: p.writer, Now: p.now,
		IdentityOn: p.identityOn}
}

// identityOn reports whether the bundle has the table of the callers (S-531: without it, the annotation alone gives
// the header with the addresses, and the forwarder does not warn of a missing statement).
func (p *Proxy) identityOn() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bundle.GetK8SIdentity() != nil
}

// table returns the table of the callers of the bundle (nil: none, the identity is off or waits).
func (p *Proxy) table() *callertable.IdentityTable {
	p.mu.Lock()
	id := p.bundle.GetK8SIdentity()
	p.mu.Unlock()
	if id == nil {
		return nil
	}
	return callertable.TableOf(hex.EncodeToString(p.fp), id.GetService(), id.GetCallers())
}

// peer returns what the proxy knows of the certificate of the tunnel of a caller (nil: none).
func (p *Proxy) peer(remote netip.Addr) *callertable.PeerCert {
	if p.peerCert != nil {
		return p.peerCert(remote)
	}
	p.mu.Lock()
	n := p.nebula
	p.mu.Unlock()
	c := n.PeerCert(remote)
	if c == nil {
		return nil
	}
	return &callertable.PeerCert{Name: c.Name(), Key: c.PublicKey(), Groups: c.Groups()}
}

// caller is the identity of a caller (plan 64 §6): the entry of the table, confirmed by the certificate of the tunnel;
// else the kind unknown.
func (p *Proxy) caller(remote netip.Addr) *serviceid.Identity {
	t := p.table()
	if t == nil {
		return &serviceid.Identity{V: serviceid.Version, Network: hex.EncodeToString(p.fp), Kind: serviceid.KindUnknown}
	}
	return t.Lookup(remote, p.peer(remote))
}

// writer returns the writer of the signed header: nil without the table (the identity is off or waits) or without a
// valid statement of the signing key.
func (p *Proxy) writer() *signed.Writer {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bundle.GetK8SIdentity() == nil || len(p.statement) == 0 || p.keys == nil || !now.Before(p.statementTo) {
		return nil
	}
	return &signed.Writer{Statement: p.statement, Key: p.keys.Signing}
}

// applyBundle takes an agreed configuration: Nebula reloads, and each open connection whose identity changed closes
// (also when the reload fails: the table only removes rights).
func (p *Proxy) applyBundle(b *apiv1.ConfigBundle) error {
	p.mu.Lock()
	before := p.bundle.GetK8SIdentity() != nil
	p.bundle, p.refetch = b, false
	p.mu.Unlock()
	err := p.reload()
	p.fwd.Recheck()
	if now := b.GetK8SIdentity() != nil; now != before {
		p.log.Info("the identity of the caller for the backend", "on", now)
		if now { // S-521: the first statement at once, not after statementRetry
			p.mu.Lock()
			p.statementNow = p.statementTo.IsZero()
			p.mu.Unlock()
			p.wakeUp()
		}
	}
	return err
}

// withoutRows returns the answer of an enrollment for state.pb: the table without its rows (plan 66 §4).
func withoutRows(res *apiv1.K8SServiceEnrollProxyResponse) *apiv1.K8SServiceEnrollProxyResponse {
	if len(res.GetConfig().GetK8SIdentity().GetCallers()) == 0 {
		return res
	}
	c := proto.CloneOf(res)
	c.Config.K8SIdentity.Callers = nil
	return c
}

// keyProtection is the protection of the keys of the proxy for its status report (plan 56 §9.3).
func (p *Proxy) keyProtection() string {
	if p.cfg.Keys == "secret" {
		return "k8s-secret"
	}
	return "memory"
}

// posture is the status report of the proxy (plan 66 §4): the capability device/service-identity-signed, the
// protection of its keys and the annotation of its Service.
func (p *Proxy) posture() *apiv1.Posture {
	p.mu.Lock()
	version := p.bundle.GetConfigVersion()
	p.mu.Unlock()
	return &apiv1.Posture{Platform: runtime.GOOS + "/" + runtime.GOARCH, Features: []string{devfeature.ServiceIdentitySigned},
		AgentVersion: p.version, KeyProtection: p.keyProtection(), ConfigVersion: version,
		K8SProxyProtocol: p.cfg.ProxyProtocol}
}

// report sends the status report of the proxy to a server node (each start, also from state.pb, and each renewal). It
// reports whether a node took it.
func (p *Proxy) report(ctx context.Context) bool {
	posture, err := proto.Marshal(p.posture())
	if err != nil {
		return false
	}
	p.mu.Lock()
	signer, version := p.signer, p.bundle.GetConfigVersion()
	p.mu.Unlock()
	for _, t := range p.targets(true) {
		c := apiv1connect.NewAgentServiceClient(apiclient.New(p.allPins(), signer, t.node), t.url)
		if _, err := c.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: version,
			AgentVersion: p.version, Posture: posture})); err != nil {
			p.log.Info("status report", "endpoint", t.url, "error", err)
			continue
		}
		return true
	}
	return false
}

// statementRetry is the shortest time between two renewals for a statement (plan 66 §5).
const statementRetry = 10 * time.Minute

// setStatement takes the statement of a certificate (nil: none) and checks it. The caller holds p.mu.
func (p *Proxy) setStatement(s *signv1.Signed) {
	p.statement, p.statementKept = nil, false
	if s != nil {
		if b, err := proto.Marshal(s); err == nil {
			p.statement = b
		}
	}
	p.checkStatement()
}

// takeStatement takes the statement of an enrollment or a renewal. A statement that the chain can not verify can be of
// a node key of a newer manifest (S-521): the proxy asks for the manifests at once. The caller holds p.mu.
func (p *Proxy) takeStatement(s *signv1.Signed) {
	p.setStatement(s)
	if len(p.statement) > 0 && p.statementTo.IsZero() && p.chain != nil {
		p.manifestsWanted = true
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// checkStatement sets statementTo: the end of the statement when a node of the newest manifest signed it for the own
// Nebula key and signing key, else zero. A backend accepts only a statement of a node of the newest manifest; after a
// change of the node keys, the proxy renews early (statementDue). The caller holds p.mu.
func (p *Proxy) checkStatement() {
	p.statementTo = time.Time{}
	if len(p.statement) == 0 || p.chain == nil || p.keys == nil {
		return
	}
	s := &signv1.Signed{}
	st := &signv1.ServiceIdKey{}
	if proto.Unmarshal(p.statement, s) != nil || proto.Unmarshal(s.GetBody(), st) != nil {
		return
	}
	cur := p.chain.Current()
	keys, nodes := sign.KeySet{}, map[sign.KeyID]string{}
	for _, n := range cur.GetNodes() {
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		keys[k.ID()], nodes[k.ID()] = k, n.GetId()
	}
	ids, err := sign.Verify(sign.PurposeServiceIDKey, s, keys)
	if err != nil {
		p.log.Warn("the statement of the signing key is not valid", "error", err)
		return
	}
	signer := false
	for _, id := range ids {
		signer = signer || nodes[id] == st.GetNodeId()
	}
	nebula, err := p.keys.NebulaPublic()
	if err != nil || !signer || st.GetNetworkId() != cur.GetNetworkId() || !bytes.Equal(nebula, st.GetNebulaPubkey()) ||
		!bytes.Equal(p.keys.Signing.Public().(ed25519.PublicKey), st.GetSigningPubkey()) {
		p.log.Warn("the statement of the signing key is not for this proxy or not of a node of the newest manifest")
		return
	}
	p.statementTo = time.UnixMilli(st.GetNotAfterMs())
}

// statementDue reports whether the proxy renews early for a statement: the table is in the bundle, and the proxy has
// no valid statement (none yet, or a node key changed) or only the statement of an older certificate (S-532), at most
// every statementRetry; at once after a new manifest or when the identity turned on (statementNow, S-521).
func (p *Proxy) statementDue(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bundle.GetK8SIdentity() == nil || (now.Before(p.statementTo) && !p.statementKept) {
		p.statementNow = false
		return false
	}
	if !p.statementNow && now.Sub(p.statementAt) < statementRetry {
		return false
	}
	p.statementNow, p.statementAt = false, now
	return true
}

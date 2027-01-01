package k8sproxy

// The identity of the caller for the backend of the Service (plan 66 §4, §5, ADR-0097): with the table of the callers
// in the bundle (ConfigBundle.k8s_identity; only with the permission, the gate, the capability and the annotation),
// the proxy writes the header of the PROXY protocol version 2 with the TLV 0xE0 of the version 2 and its signature
// 0xE1. In the mode certificate (plan 77 §4.7) a caller without a row gets the identity of its certificate. The rows
// and the mode are not stored in state.pb: after a start from it, each caller is unknown until the first agreed
// configuration (ADR-0002: the secure default).

import (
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
	"github.com/scm2342/magrathea/internal/idstatement"
	"github.com/scm2342/magrathea/internal/overlayproxy"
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
	return callertable.TableOf(hex.EncodeToString(p.fp), id.GetService(), id.GetCallers()).
		WithCert(id.GetMode(), id.GetCertPath())
}

// peer returns what the proxy knows of the certificate of the tunnel of a caller (nil: none).
func (p *Proxy) peer(remote netip.Addr) *callertable.PeerCert {
	if p.peerCert != nil {
		return p.peerCert(remote)
	}
	p.mu.Lock()
	n := p.nebula
	p.mu.Unlock()
	return n.Peer(remote)
}

// caller is the identity of a caller (plan 64 §6): the entry of the table, confirmed by the certificate of the tunnel;
// else the kind unknown.
func (p *Proxy) caller(remote netip.Addr) *serviceid.Identity {
	return overlayproxy.CallerOf(p.table(), p.peer(remote), remote, hex.EncodeToString(p.fp), "")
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
	other := p.bundle.GetK8SIdentity().GetService() != b.GetK8SIdentity().GetService()
	p.bundle, p.refetch = b, false
	if other { // the statement must have the field service of the table
		p.checkStatement()
	}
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

// withoutRows returns the answer of an enrollment for state.pb: the table without its rows (plan 66 §4), always in the
// mode table and without the path of the certificate, also with no rows (plan 77 §4.7, ADR-0104 item 6). After a
// start from state.pb each caller is thus unknown: an empty list in the mode certificate would give a reduced caller
// the identity of its old certificate.
func withoutRows(res *apiv1.K8SServiceEnrollProxyResponse) *apiv1.K8SServiceEnrollProxyResponse {
	if res.GetConfig().GetK8SIdentity() == nil {
		return res
	}
	c := proto.CloneOf(res)
	id := c.Config.K8SIdentity
	id.Callers, id.Mode, id.CertPath = nil, callertable.ModeTable, nil
	return c
}

// keyProtection is the protection of the keys of the proxy for its status report (plan 56 §9.3).
func (p *Proxy) keyProtection() string {
	if p.cfg.Keys == "secret" {
		return "k8s-secret"
	}
	return "memory"
}

// posture is the status report of the proxy (plan 66 §4): the capabilities device/service-identity-signed and
// device/service-identity-cert (plan 77 §4.7), the protection of its keys and the annotation of its Service.
func (p *Proxy) posture() *apiv1.Posture {
	p.mu.Lock()
	version := p.bundle.GetConfigVersion()
	p.mu.Unlock()
	return &apiv1.Posture{Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Features:     []string{devfeature.ServiceIdentityCert, devfeature.ServiceIdentitySigned},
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
	nebula, err := p.keys.NebulaPublic()
	if err != nil {
		return
	}
	// The field service of the bundle (plan 71 §4); without the table, the writer does not use the statement.
	end, err := idstatement.Check(p.statement, p.chain.Current(), idstatement.Want{Nebula: nebula,
		Signing: p.keys.Signing.Public().(ed25519.PublicKey), Service: p.bundle.GetK8SIdentity().GetService()})
	if err != nil {
		p.log.Warn("no signed identity of the caller", "error", err)
		return
	}
	p.statementTo = end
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

// renewalFailed: when no server node could serve the renewal (for example, the node starts again after a rotation of
// its keys), the proxy tries again for a statement at the next check, not after statementRetry.
func (p *Proxy) renewalFailed(err error) {
	if connect.CodeOf(err) == connect.CodeUnavailable {
		p.mu.Lock()
		p.statementNow = true
		p.mu.Unlock()
	}
}

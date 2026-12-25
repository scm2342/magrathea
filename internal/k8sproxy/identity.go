package k8sproxy

// The identity of the caller for the backend of the Service (plan 66 §4, §5, ADR-0097): with the table of the callers
// in the bundle (ConfigBundle.k8s_identity; only with the permission, the gate, the capability and the annotation),
// the proxy writes the header of the PROXY protocol version 2 with the TLV 0xE0 of the version 2 and its signature
// 0xE1. The rows are not stored in state.pb: after a start from it, each caller is unknown until the first agreed
// configuration (ADR-0002: the secure default).

import (
	"context"
	"encoding/hex"
	"net/netip"
	"runtime"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"google.golang.org/protobuf/proto"
)

// forwarder returns the forwarder of the proxy: the limits of S-339 (the defaults), the identity of the caller and
// the writer of the signed header.
func (p *Proxy) forwarder() *overlayproxy.Forwarder {
	return &overlayproxy.Forwarder{Log: p.log, Caller: p.caller, Writer: p.writer, Now: p.now}
}

// table returns the table of the callers of the bundle (nil: none, the identity is off or waits).
func (p *Proxy) table() *overlayproxy.IdentityTable {
	p.mu.Lock()
	id := p.bundle.GetK8SIdentity()
	p.mu.Unlock()
	if id == nil {
		return nil
	}
	return overlayproxy.TableOf(hex.EncodeToString(p.fp), id.GetService(), id.GetCallers())
}

// peer returns what the proxy knows of the certificate of the tunnel of a caller (nil: none).
func (p *Proxy) peer(remote netip.Addr) *overlayproxy.PeerCert {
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
	return &overlayproxy.PeerCert{Name: c.Name(), Key: c.PublicKey(), Groups: c.Groups()}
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
// statement of the signing key.
func (p *Proxy) writer() *signed.Writer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bundle.GetK8SIdentity() == nil || len(p.statement) == 0 || p.keys == nil {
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

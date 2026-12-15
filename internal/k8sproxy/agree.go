package k8sproxy

// The agreement of a second node on a new configuration (S-334 of SR-2026-12-15; ADR-0043, as the agent): with two or
// more nodes in the manifest, the proxy applies a new configuration only when another node gives the same agreement
// hash; it never applies an older version. The configuration of the enrollment is the first one (as at the join of an
// agent).

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/nebulacfg"
)

// agreeRetry is the time between two questions for the agreement of a waiting configuration.
const agreeRetry = 30 * time.Second

// peerTimeout is the deadline of the question to one other node.
const peerTimeout = 10 * time.Second

// newer refuses a configuration older than the applied one.
func (p *Proxy) newer(b *apiv1.ConfigBundle) error {
	p.mu.Lock()
	cur := p.bundle
	p.mu.Unlock()
	if cur != nil && b.GetConfigVersion() < cur.GetConfigVersion() {
		return fmt.Errorf("configuration version %d is older than the applied version %d", b.GetConfigVersion(),
			cur.GetConfigVersion())
	}
	return nil
}

// agreed returns b with the blocklists of the first other node that has the same agreement hash; b itself when the
// manifest has no other node or the admin turned the agreement off; nil when no other node agrees.
func (p *Proxy) agreed(ctx context.Context, b *apiv1.ConfigBundle, from string) (*apiv1.ConfigBundle, error) {
	p.mu.Lock()
	chain := p.chain
	p.mu.Unlock()
	if chain == nil || chain.Current().GetConfigAgreementOff() {
		return b, nil
	}
	var others []target
	seen := map[string]bool{from: true}
	for _, n := range chain.Current().GetNodes() {
		if seen[n.GetId()] || len(n.GetApiEndpoints()) == 0 {
			continue
		}
		seen[n.GetId()] = true
		others = append(others, target{url: n.GetApiEndpoints()[0], node: n.GetId()})
	}
	if len(others) == 0 {
		return b, nil
	}
	want, err := nebulacfg.AgreementHash(b)
	if err != nil {
		return nil, err
	}
	fetch := p.fetch
	if fetch == nil {
		fetch = p.fetchBundle
	}
	for _, t := range others {
		o, err := fetch(ctx, t)
		if err != nil {
			p.log.Info("agreement: the node does not answer", "node", t.node, "error", err)
			continue
		}
		got, err := nebulacfg.AgreementHash(o)
		if err != nil || string(got) != string(want) {
			continue
		}
		return nebulacfg.MergeBlocklists(b, o)
	}
	return nil, nil
}

// fetchBundle asks the node of t for the configuration of the device (no known hash: the node answers at once).
func (p *Proxy) fetchBundle(ctx context.Context, t target) (*apiv1.ConfigBundle, error) {
	ctx, cancel := context.WithTimeout(ctx, peerTimeout)
	defer cancel()
	p.mu.Lock()
	signer := p.signer
	p.mu.Unlock()
	c := apiv1connect.NewAgentServiceClient(apiclient.New(p.allPins(), signer, t.node), t.url)
	r, err := c.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		return nil, err
	}
	if r.Msg.GetConfig() == nil {
		return nil, fmt.Errorf("no configuration")
	}
	return r.Msg.GetConfig(), nil
}

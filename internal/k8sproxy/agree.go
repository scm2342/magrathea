package k8sproxy

// The agreement of a second node on a new configuration (S-334 of SR-2026-12-15; ADR-0043, as the agent): with two or
// more nodes in the manifest, the proxy applies a new configuration only when another node gives the same agreement
// hash; it never applies an older version. The configuration of the enrollment is the first one (as at the join of an
// agent).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"google.golang.org/protobuf/proto"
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
		return nil, errors.New("no configuration")
	}
	return r.Msg.GetConfig(), nil
}

// manifestCheck is the time between two questions for newer manifests (S-338, as the agent: F06 of plan 30).
// manifestWake is the shortest time between two questions when the proxy knows of a newer manifest (S-521).
const (
	manifestCheck = 10 * time.Minute
	manifestWake  = 10 * time.Second
)

// wakeUp starts the next check of the loop of Run at once.
func (p *Proxy) wakeUp() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// noteManifestVersion takes latest_manifest_version of a long-poll answer: a newer version than the chain makes the
// proxy ask for the manifests at once (S-521: after a rotation of the node keys, the statement of the old key is not
// valid at the backends that have the new chain).
func (p *Proxy) noteManifestVersion(v uint64) {
	p.mu.Lock()
	newer := p.chain != nil && v > p.chain.Current().GetVersion()
	if newer {
		p.manifestsWanted = true
	}
	p.mu.Unlock()
	if newer {
		p.wakeUp()
	}
}

// manifestsDue reports whether the proxy asks for newer manifests at now; last is the time of the last question.
func (p *Proxy) manifestsDue(now, last time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Sub(last) >= manifestCheck || (p.manifestsWanted && now.Sub(last) >= manifestWake) {
		p.manifestsWanted = false
		return true
	}
	return false
}

// addManifests appends the manifests after the current version to the chain (each verified by the current one). It
// reports whether the chain changed. A manifest that does not verify is an error; the chain keeps the verified part.
func (p *Proxy) addManifests(ms []*signv1.Signed) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.chain == nil {
		return false, errors.New("no manifest chain")
	}
	changed := false
	for _, s := range ms {
		m := &signv1.Manifest{}
		if proto.Unmarshal(s.GetBody(), m) != nil {
			return changed, errors.New("a manifest can not be read")
		}
		if m.GetVersion() <= p.chain.Current().GetVersion() {
			continue
		}
		if err := p.chain.Append(s); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// followManifests asks the server nodes in turn for manifests newer than the current one (S-338: a removed node is
// no longer a target or a pin, a new CA is known; takeManifests).
func (p *Proxy) followManifests(ctx context.Context) {
	p.mu.Lock()
	signer, chain := p.signer, p.chain
	p.mu.Unlock()
	if chain == nil {
		return
	}
	for _, t := range p.targets(true) {
		cctx, cancel := context.WithTimeout(ctx, peerTimeout)
		c := apiv1connect.NewAgentServiceClient(apiclient.New(p.allPins(), signer, t.node), t.url)
		r, err := c.GetManifests(cctx, connect.NewRequest(&apiv1.GetManifestsRequest{
			SinceVersion: chain.Current().GetVersion()}))
		cancel()
		if err != nil {
			p.log.Info("manifests", "endpoint", t.url, "error", err)
			continue
		}
		if err := p.takeManifests(r.Msg.GetManifests()); err != nil {
			p.log.Warn("manifests of a node refused", "node", t.node, "error", err)
			continue
		}
		return
	}
}

// takeManifests appends the manifests to the chain. After a change, the proxy checks its statement (plan 66 §5: only
// a node of the newest manifest) and renews at once for a new one (S-521), and a new CA bundle reloads Nebula.
func (p *Proxy) takeManifests(ms []*signv1.Signed) error {
	p.mu.Lock()
	if p.chain == nil {
		p.mu.Unlock()
		return errors.New("no manifest chain")
	}
	before := string(p.chain.CABundlePEM())
	p.mu.Unlock()
	changed, err := p.addManifests(ms)
	if !changed {
		return err
	}
	p.mu.Lock()
	ca, version := string(p.chain.CABundlePEM()), p.chain.Current().GetVersion()
	p.checkStatement()
	if p.bundle.GetK8SIdentity() != nil && p.statementTo.IsZero() {
		p.statementNow = true
	}
	p.mu.Unlock()
	p.log.Info("new manifest", "version", version)
	if ca != before {
		if err := p.reload(); err != nil {
			p.log.Error("reload after a new manifest", "error", err)
		}
	}
	return err
}

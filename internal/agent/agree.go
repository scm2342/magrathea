package agent

// The agreement of a second node on a new configuration (ADR-0043, question 148, F28 of plan 30): with two or more
// nodes in the manifest, the agent applies a new compiled configuration only when another node gives the same
// agreement hash (nebulacfg.AgreementHash). Without the agreement, the current configuration stays (Nebula
// continues), and the agent asks again after agreeRetry.

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/nebulacfg"
)

// agreeRetry is the time between two questions for the agreement of a pending configuration.
const agreeRetry = 30 * time.Second

// peerTimeout is the deadline of the question to one other node.
const peerTimeout = 10 * time.Second

// otherNodes returns the nodes of the current manifest except from.
func (a *Agent) otherNodes(from string) []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.chain == nil {
		return nil
	}
	var out []string
	for _, n := range a.chain.Current().GetNodes() {
		if n.GetId() != from {
			out = append(out, n.GetId())
		}
	}
	return out
}

// fetchPeerBundle asks one node for its configuration of this host (WatchConfig without a known hash: the node
// answers at once).
func (a *Agent) fetchPeerBundle(ctx context.Context, c *client, node string) (*apiv1.ConfigBundle, error) {
	ctx, cancel := context.WithTimeout(WithNode(ctx, node), peerTimeout)
	defer cancel()
	var b *apiv1.ConfigBundle
	err := c.agentCallOn(ctx, node, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		r, err := s.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{KnownManifestVersion: a.state.ManifestVersion}))
		if err == nil {
			b = r.Msg.GetConfig()
		}
		return err
	})
	if err == nil && b == nil {
		err = errors.New("no configuration")
	}
	return b, err
}

// agree returns b with the blocklists of the first other node that agrees, or nil when none agrees.
func (a *Agent) agree(ctx context.Context, c *client, b *apiv1.ConfigBundle, others []string) (*apiv1.ConfigBundle, error) {
	want, err := nebulacfg.AgreementHash(b)
	if err != nil {
		return nil, err
	}
	fetch := a.peerBundle
	if fetch == nil {
		fetch = a.fetchPeerBundle
	}
	for _, node := range others {
		o, err := fetch(ctx, c, node)
		if err != nil {
			a.log.Info("agreement: the node does not answer", "node", node, "error", err)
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

// consider handles a new bundle of the node from: the local checks, the agreement, then applyConfig.
func (a *Agent) consider(ctx context.Context, c *client, b *apiv1.ConfigBundle, from string) error {
	if err := a.checkBundle(b); err != nil {
		return a.applyConfig(ctx, c, b) // refused there, with the log and the metric
	}
	peers := a.peers
	if peers == nil {
		peers = a.otherNodes
	}
	others := peers(from)
	if len(others) == 0 {
		a.pending = nil
		return a.applyConfig(ctx, c, b)
	}
	merged, err := a.agree(ctx, c, b, others)
	if err != nil {
		return err
	}
	if merged == nil {
		if a.pending == nil || string(a.pending.GetConfigHash()) != string(b.GetConfigHash()) {
			a.m.disagreed.Inc()
			a.log.Warn("new configuration not applied: no second node confirms it yet", "node", from,
				"config_version", b.GetConfigVersion())
		}
		a.pending, a.pendingFrom, a.pendingAt = b, from, a.opt.Now()
		return nil
	}
	a.pending = nil
	return a.applyConfig(ctx, c, merged)
}

// retryPending asks again for the agreement on the pending bundle, at most each agreeRetry.
func (a *Agent) retryPending(ctx context.Context, c *client) error {
	if a.pending == nil || a.opt.Now().Sub(a.pendingAt) < agreeRetry {
		return nil
	}
	return a.consider(ctx, c, a.pending, a.pendingFrom)
}

package agent

// The agreement of a second node on a new configuration (ADR-0043, question 148, F28 of plan 30): with two or more
// nodes in the manifest, the agent applies a new compiled configuration only when another node gives the same
// agreement hash (nebulacfg.AgreementHash). Without the agreement, the current configuration stays (Nebula
// continues), and the agent asks again after agreeRetry.

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/nebulacfg"
)

// agreeRetry is the time between two questions for the agreement of a pending configuration.
const agreeRetry = 30 * time.Second

// peerTimeout is the deadline of the question to one other node.
const peerTimeout = 10 * time.Second

// agreementOff reports whether the admin turned the agreement off in the verified manifest (ADR-0043).
func (a *Agent) agreementOff() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.chain != nil && a.chain.Current().GetConfigAgreementOff()
}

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
	if len(others) == 0 || a.agreementOff() {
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

// manifestCheck is the time between two questions to another node for newer manifests (F06 of plan 30: a node
// can not hide a newer manifest from its agents).
const manifestCheck = 10 * time.Minute

// checkManifests asks the next other node of the manifest (in a network with one node: that node) for manifests
// newer than the current one and for the freshness statement of the voters, at most each manifestCheck. The chain
// verifies each manifest; one that does not verify changes nothing. When the newest statement is older than
// freshness.MaxAge, the agent asks each node and warns (ADR-0043).
func (a *Agent) checkManifests(ctx context.Context, c *client) {
	now := a.opt.Now()
	if !a.manifestAt.IsZero() && now.Sub(a.manifestAt) < manifestCheck {
		return
	}
	a.manifestAt = now
	peers := a.peers
	if peers == nil {
		peers = a.otherNodes
	}
	last, _ := a.lastNode.Load().(string)
	if last == "" {
		last = a.state.NodeID // no call yet: the node of the join
	}
	others := peers(last)
	// The other nodes in turn (from a new one at each check); in a network with one node, that node.
	var nodes []string
	for i := range others {
		nodes = append(nodes, others[(a.manifestTurn+i)%len(others)])
	}
	a.manifestTurn++
	if len(nodes) == 0 && last != "" {
		nodes = []string{last}
	}
	stale := a.state.ManifestConfirmedMs > 0 && now.Sub(time.UnixMilli(a.state.ManifestConfirmedMs)) > freshness.MaxAge
	if stale {
		a.log.Warn("the manifest has no freshness statement of the voters for more than 7 days: asking each node",
			"confirmed", time.UnixMilli(a.state.ManifestConfirmedMs).UTC().Format(time.RFC3339))
		nodes = others
		if last != "" {
			nodes = append([]string{last}, others...)
		}
	}
	fetch := a.peerManifests
	if fetch == nil {
		fetch = a.fetchPeerManifests
	}
	// Until one node gave a valid statement for the current manifest (each node gives its manifests).
	changed, confirmed := false, false
	for _, node := range nodes {
		ms, fresh, err := fetch(ctx, c, node, a.state.ManifestVersion)
		if err != nil {
			a.log.Info("manifests of another node", "node", node, "error", err)
			continue
		}
		if len(ms) > 0 {
			if err := a.addManifests(ms); err != nil {
				a.log.Warn("manifests of another node refused", "node", node, "error", err)
				continue
			}
			changed = true
		}
		if fresh == nil {
			a.log.Info("the node has no freshness statement yet", "node", node)
		} else if a.confirm(fresh) {
			changed = true
		}
		if a.state.ManifestConfirmedVersion == a.state.ManifestVersion &&
			a.state.ManifestConfirmedMs >= freshness.Hour(now)-freshness.Interval.Milliseconds() {
			confirmed = true // a statement of the current manifest, of this or the last hour
		}
		if confirmed && !stale {
			break
		}
	}
	if changed {
		if err := a.saveState(); err != nil {
			a.log.Warn("state", "error", err)
		}
	}
}

// confirm keeps the time of a valid freshness statement for the current manifest when it is newer.
func (a *Agent) confirm(st *signv1.Signed) bool {
	if st == nil {
		return false
	}
	fp, err := hex.DecodeString(a.state.Fingerprint)
	if err != nil {
		return false
	}
	a.mu.RLock()
	var m *signv1.Manifest
	if a.chain != nil {
		m = a.chain.Current()
	}
	a.mu.RUnlock()
	if m == nil {
		return false
	}
	t, err := freshness.Verify(st, fp, m)
	if err != nil {
		a.log.Info("freshness statement not valid for the current manifest", "error", err)
		return false
	}
	ms := t.UnixMilli()
	if m.GetVersion() > a.state.ManifestConfirmedVersion || ms > a.state.ManifestConfirmedMs {
		a.state.ManifestConfirmedMs = max(ms, a.state.ManifestConfirmedMs)
		a.state.ManifestConfirmedVersion = m.GetVersion()
		return true
	}
	return false
}

func (a *Agent) fetchPeerManifests(ctx context.Context, c *client, node string, since uint64) ([]*signv1.Signed, *signv1.Signed, error) {
	ctx, cancel := context.WithTimeout(ctx, peerTimeout)
	defer cancel()
	var out []*signv1.Signed
	var fresh *signv1.Signed
	err := c.agentCallOn(ctx, node, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		r, err := s.GetManifests(ctx, connect.NewRequest(&apiv1.GetManifestsRequest{SinceVersion: since}))
		if err == nil {
			out, fresh = r.Msg.GetManifests(), r.Msg.GetFreshness()
		}
		return err
	})
	return out, fresh, err
}

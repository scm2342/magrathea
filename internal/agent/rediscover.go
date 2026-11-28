package agent

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/apiclient"
)

// rediscoverEvery is the minimum time between two searches for nodes with new keys.
const rediscoverEvery = 5 * time.Minute

// rediscoverMaxBytes limits the answer of a node without a pin.
const rediscoverMaxBytes = 4 << 20

// rediscover asks the underlay endpoints of the manifest for the manifest chain, without the TLS pin (ADR-0046):
// after a restore from a backup, the node has new keys at the old endpoints, and the manifest of the restore has
// its new pins. The agent takes only manifests that the chain verifies (the voters of its manifest, or the root,
// sign each step), so the server cannot give a false manifest. It returns true when the manifest changed. At most
// one search with an answer each rediscoverEvery.
func (a *Agent) rediscover(ctx context.Context) bool {
	now := a.opt.Now()
	last := a.rediscoveredAt.Load()
	if last != 0 && now.Sub(time.UnixMilli(last)) < rediscoverEvery || !a.rediscoveredAt.CompareAndSwap(last, now.UnixMilli()) {
		return false
	}
	a.mu.Lock()
	before := a.chain.Current().GetVersion()
	a.mu.Unlock()
	h := &http.Client{Transport: &http.Transport{
		// No pin: the chain of manifests is the check.
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, //nolint:gosec // ADR-0046
		DialContext:         (&net.Dialer{Timeout: apiclient.DialTimeout}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}}
	defer h.CloseIdleConnections()
	// A search without an answer (the nodes are down) does not count for the interval.
	answered := false
	defer func() {
		if !answered {
			a.rediscoveredAt.CompareAndSwap(now.UnixMilli(), last)
		}
	}()
	seen := map[string]bool{}
	for _, t := range a.targets() {
		if t.overlay || seen[t.base] {
			continue
		}
		seen[t.base] = true
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		res, err := apiv1connect.NewEnrollServiceClient(h, t.base, connect.WithReadMaxBytes(rediscoverMaxBytes)).
			GetNetworkManifests(cctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		cancel()
		if err != nil {
			continue
		}
		answered = true
		if err := a.addManifests(res.Msg.GetManifests()); err != nil {
			a.log.Warn("the manifests of a node without a pin do not verify", "endpoint", t.base, "error", err)
		}
		a.mu.Lock()
		after := a.chain.Current().GetVersion()
		a.mu.Unlock()
		if after > before {
			if err := a.saveState(); err != nil {
				a.log.Warn("agent.json", "error", err)
			}
			a.log.Info("new manifest from a node with a new key (a restore?)", "endpoint", t.base, "version", after)
			return true
		}
	}
	return false
}

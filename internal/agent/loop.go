package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/rand/v2"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula/cert"
)

// Version is the version of the agent in the status report (set by the binary).
var Version = "dev"

// clockWarning is the clock difference above which the agent warns (plans/08).
const clockWarning = 30 * time.Second

// Run runs the control loop (plans/18) until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.state == nil {
		if err := a.Load(); err != nil {
			return err
		}
	}
	if a.opt.SocketPath != "" {
		go func() {
			if err := a.ServeSocket(ctx, a.opt.SocketPath, a.opt.SocketGroup); err != nil {
				a.log.Error("agent socket", "error", err)
			}
		}()
	}
	c := a.newClient()
	backoff := time.Second
	for ctx.Err() == nil {
		err := a.Step(ctx, c, 70*time.Second)
		a.m.steps.WithLabelValues(result(err)).Inc()
		if err != nil {
			a.log.Warn("agent step", "error", err, "retry_in", backoff)
			// Exponential backoff with a random delay (plans/08 G4).
			select {
			case <-ctx.Done():
			case <-time.After(backoff + time.Duration(rand.Int64N(int64(backoff)/2+1))):
			}
			backoff = min(2*backoff, time.Minute)
			continue
		}
		a.m.lastSuccess.Store(a.opt.Now().Unix())
		backoff = time.Second
	}
	return nil
}

// Step is one pass of the control loop: renewal (or the bootstrap fallback), then one long-poll of the
// configuration and the manifests. wait limits the long-poll.
func (a *Agent) Step(ctx context.Context, c *client, wait time.Duration) error {
	// A failed rotation does not stop the renewal: the old keys stay valid (plans/02).
	if err := a.rotateKeys(ctx, c); err != nil {
		a.log.Warn("key rotation", "error", err)
	}
	if err := a.renew(ctx, c); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req := &apiv1.WatchConfigRequest{KnownManifestVersion: a.state.ManifestVersion}
	if b := a.currentBundle(); b != nil {
		req.KnownVersion, req.KnownHash = b.GetConfigVersion(), b.GetConfigHash()
	}
	if f, err := hex.DecodeString(a.state.FailedConfigHash); err == nil && len(f) > 0 {
		req.KnownHash = f // wait for a configuration other than the failed one
	}
	var resp *connect.Response[apiv1.WatchConfigResponse]
	err := c.agentCall(wctx, func(s apiv1connect.AgentServiceClient) error {
		var err error
		resp, err = s.WatchConfig(wctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		if wctx.Err() != nil && ctx.Err() == nil {
			return nil // the long-poll ended without an answer
		}
		return err
	}
	a.checkClock(resp.Msg.GetServerTimeMs())
	if resp.Msg.GetLatestManifestVersion() > a.state.ManifestVersion {
		var mr *connect.Response[apiv1.GetManifestsResponse]
		if err := c.agentCall(ctx, func(s apiv1connect.AgentServiceClient) error {
			var err error
			mr, err = s.GetManifests(ctx, connect.NewRequest(&apiv1.GetManifestsRequest{SinceVersion: a.state.ManifestVersion}))
			return err
		}); err != nil {
			return err
		}
		if err := a.addManifests(mr.Msg.GetManifests()); err != nil {
			return err
		}
	}
	if b := resp.Msg.GetConfig(); b != nil {
		if old := a.currentBundle(); old == nil || !bytes.Equal(old.GetConfigHash(), b.GetConfigHash()) {
			return a.applyConfig(ctx, c, b)
		}
	}
	return nil
}

func (a *Agent) checkClock(serverMs int64) {
	if serverMs == 0 {
		return
	}
	if d := time.UnixMilli(serverMs).Sub(a.opt.Now()).Abs(); d > clockWarning {
		a.log.Warn("the clock differs from the server", "difference", d)
	}
}

// report sends the status after a new configuration; rollbackReason is not empty after a dead-man rollback.
func (a *Agent) report(ctx context.Context, c *client, version uint64, rollbackReason string) {
	err := c.agentCall(ctx, func(s apiv1connect.AgentServiceClient) error {
		_, err := s.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: version,
			AgentVersion: Version, Rollback: rollbackReason != "", RollbackReason: rollbackReason}))
		return err
	})
	if err != nil {
		a.log.Info("status report", "error", err)
	}
}

// due reports whether a certificate is missing, or older than the fraction of its lifetime (from its issue time).
func due(pemBytes []byte, now time.Time, fraction float64) bool {
	if len(pemBytes) == 0 {
		return true
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return true
	}
	return pki.RenewalDue(c, now, fraction)
}

// renew renews the operational certificate after 1/4 of its lifetime and the bootstrap certificate after 1/2
// (plans/18). A pending or quarantined device asks for the operational certificate until it is active. If the
// renewal fails and the operational certificate expires soon, the agent installs the bootstrap certificate (spike
// two-certs).
func (a *Agent) renew(ctx context.Context, c *client) error {
	now := a.opt.Now()
	cur := a.currentCerts()
	opDue, bootDue := due(cur.operational, now, 0.25), due(cur.bootstrap, now, 0.5)
	if !opDue && !bootDue {
		return nil
	}
	var resp *connect.Response[apiv1.RenewResponse]
	err := c.agentCall(ctx, func(s apiv1connect.AgentServiceClient) error {
		var err error
		resp, err = s.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true, Bootstrap: bootDue}))
		if connect.CodeOf(err) == connect.CodePermissionDenied && bootDue {
			// Not active (pending, quarantined): only the bootstrap certificate.
			resp, err = s.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true}))
		}
		return err
	})
	if connect.CodeOf(err) == connect.CodePermissionDenied && !bootDue {
		return nil // not active; nothing to renew yet
	}
	a.m.renewals.WithLabelValues(result(err)).Inc()
	if err != nil {
		if len(cur.operational) > 0 && !usable(cur.operational, now, bootstrapMargin) {
			if host, _ := a.gens.Read("host.crt"); !bytes.Equal(host, cur.bootstrap) {
				a.log.Warn("renewal failed and the operational certificate expires: bootstrap certificate installed", "error", err)
				a.m.fallbacks.Inc()
				if b := a.currentBundle(); b != nil {
					if _, werr := a.writeGeneration(b, cur); werr != nil {
						return werr
					}
				}
			}
		}
		return err
	}
	a.checkClock(resp.Msg.GetServerTimeMs())
	next := cur
	if b := resp.Msg.GetCerts().GetBootstrapCert(); len(b) > 0 {
		next.bootstrap = b
	}
	if o := resp.Msg.GetCerts().GetOperationalCert(); len(o) > 0 {
		next.operational = o
	}
	a.state.DeviceState = stateName(resp.Msg.GetState())
	if err := a.saveState(); err != nil {
		return err
	}
	if bytes.Equal(next.bootstrap, cur.bootstrap) && bytes.Equal(next.operational, cur.operational) {
		return nil
	}
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	_, err = a.writeGeneration(b, next)
	return err
}

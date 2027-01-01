package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/slackhq/nebula/cert"
)

// Version is the version of the agent in the status report (set by the binary).
var Version = "dev"

// clockWarning is the clock difference above which the agent warns (plans/08).
const clockWarning = 30 * time.Second

// Run runs the control loop (plans/18) until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	a.runStop.Store(&stop)
	if err := a.completeForget(); err != nil { // S-79
		return err
	}
	served := false
	if a.state == nil {
		// Plan 40 (ADR-0065): a device that did not join: the mode "not joined" until the join (the socket stays).
		if _, err := os.Stat(a.path("agent.json")); errors.Is(err, os.ErrNotExist) && a.opt.SocketPath != "" {
			if err := a.awaitJoin(ctx); err != nil || ctx.Err() != nil {
				return err
			}
			served = true
		} else if err := a.Load(); err != nil {
			return err
		}
	}
	sockErr := make(chan error, 1)
	if a.opt.SocketPath != "" && !served {
		go serveSocketOrStop(ctx, a.log, socketFailureStops, func(ctx context.Context) error {
			return a.ServeSocket(ctx, a.opt.SocketPath, a.opt.SocketGroup)
		}, func(err error) { sockErr <- err; stop() })
	}
	// The stub resolver of the overlay zone (plans/21): it binds the overlay addresses when Nebula made the
	// interface, and tries again every 10 s.
	if !a.opt.NoStub {
		go a.stub.Run(ctx, a.dnsCurrent, a.opt.DNSPort, 10*time.Second, a.dnsCh, func(err error) {
			a.log.Warn("dns stub resolver (it tries again every 10 s)", "error", err)
		}, func(listen []string) {
			a.log.Info("dns stub resolver", "listen", listen)
		})
	}
	go a.keepReloaded(ctx, 2*time.Second)
	// Plan 75: the local diagnostic capture (a capture before its end goes on after a restart).
	if err := a.openCapture(); err != nil {
		a.log.Warn("capture: the folder of the capture", "error", err)
	} else {
		go a.captureLoop(ctx)
	}
	c := a.newClient()
	backoff := time.Second
	for ctx.Err() == nil {
		// "Forget network" (plan 41 §2.2): the agent deletes its state and stops; no more steps.
		if a.forgetting.Load() {
			<-ctx.Done()
			continue
		}
		// ADR-0066: disconnected by the user: no contact with the server nodes until the connect.
		if _, off := a.disconnected(); off {
			select {
			case <-ctx.Done():
			case <-a.switchCh:
			}
			continue
		}
		wait := a.pollWait(a.opt.Now())
		starting := a.startPending.Load()
		if starting {
			wait = time.Second // after a connect: the renewal and the configuration first, then Nebula
		}
		sctx, cancel := context.WithCancel(ctx)
		a.stepCancel.Store(&cancel)
		err := a.Step(sctx, c, wait)
		a.stepCancel.Store(nil)
		cancel()
		if _, off := a.disconnected(); off {
			continue // a disconnect during the step: its result does not count
		}
		if err == nil && starting {
			if serr := a.opt.Switcher.StartNebula(ctx); serr != nil {
				a.log.Warn("the start of Nebula after the connect", "error", serr)
			} else {
				a.startPending.Store(false)
				// The report without the disconnect at once (the admin sees the device as connected again).
				version := uint64(0)
				if b := a.currentBundle(); b != nil {
					version = b.GetConfigVersion()
				}
				a.report(ctx, c, version, "")
			}
		}
		a.m.steps.WithLabelValues(result(err)).Inc()
		if a.renewWoken.Swap(false) {
			continue // RenewNow (plan 68 §4.6): the next step at once, without the backoff
		}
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
	select {
	case err := <-sockErr:
		return err
	default:
		return nil
	}
}

// serveSocketOrStop serves the agent socket until ctx ends. A failure stops the agent when fatal (Windows, ADR-0088:
// another program holds the name of the pipe; the service manager starts the agent again, S-384), else the agent logs
// it and runs without a socket (Unix).
func serveSocketOrStop(ctx context.Context, log *slog.Logger, fatal bool, serve func(context.Context) error,
	stop func(error)) {
	err := serve(ctx)
	if err == nil || ctx.Err() != nil {
		return
	}
	if !fatal {
		log.Error("agent socket", "error", err)
		return
	}
	log.Error("agent socket: the agent stops (the service manager starts it again)", "error", err)
	stop(err)
}

// Step is one pass of the control loop: renewal (or the bootstrap fallback), then one long-poll of the
// configuration and the manifests. wait limits the long-poll.
func (a *Agent) Step(ctx context.Context, c *client, wait time.Duration) error {
	if err := a.writeIdentityChain(); err != nil {
		a.log.Warn("the manifest chain for the verifiers of the signed identity", "error", err)
	}
	// A failed rotation does not stop the renewal: the old keys stay valid (plans/02).
	if err := a.rotateKeys(ctx, c); err != nil {
		a.log.Warn("key rotation", "error", err)
	}
	renew := a.renew
	if a.renewFn != nil {
		renew = a.renewFn
	}
	// S-26 (SR-2026-12-02): a refusal of the nodes (idle, a confirmation due, an update necessary) does not stop the
	// rest of the step: the configuration, the manifests and the blocklist still change. The step returns the refusal.
	refused := renew(ctx, c)
	// Plan 68 §4.6: a rate-limited renewal (ResourceExhausted) does not skip the configuration step either.
	if code := connect.CodeOf(refused); refused != nil && code != connect.CodeFailedPrecondition &&
		code != connect.CodeResourceExhausted {
		return refused
	}
	// The WireGuard bridges of this host (plan 58 §9): a failure stops only the bridge.
	if err := a.bridgeStep(ctx, clientBridgeAPI{c}); err != nil && !errors.Is(err, errNoBridgeKeys) {
		a.log.Warn("the WireGuard bridges of this host", "error", err)
	}
	// The services of this host (plan 61 §5): a failure stops only the service.
	if err := a.serviceStep(ctx, clientServiceAPI{c}); err != nil && !errors.Is(err, errNoServiceKeys) {
		a.log.Warn("the services of this host", "error", err)
	}
	if !a.serviceEarly.Next().IsZero() { // the service step can set it: the long-poll of this step ends in time for it
		wait = min(wait, a.pollWait(a.opt.Now()))
	}
	if err := a.configStep(ctx, c, wait); err != nil {
		return err
	}
	return refused
}

// configStep is the part of Step after the renewal: the posture report, the pending configuration, the manifests, and
// one long-poll of the configuration.
func (a *Agent) configStep(ctx context.Context, c *client, wait time.Duration) error {
	a.checkHostFirewall() // plan 54: a change of the firewall of a gateway or an exit node
	a.checkRunStates()    // S-430: a bridge or a proxy of a service that stops or runs again
	// The posture report also each hour (plans/24): a change of the overrides between two configurations.
	if b := a.currentBundle(); b != nil && a.opt.Now().Sub(time.UnixMilli(a.lastReport.Load())) >= postureInterval {
		a.report(ctx, c, b.GetConfigVersion(), "")
	}
	if err := a.retryPending(ctx, c); err != nil {
		return err
	}
	a.retryGrantReports(ctx) // S-226: the withdrawals that wait
	a.checkManifests(ctx, c)
	if a.pending != nil && wait > agreeRetry {
		wait = agreeRetry // ask the other nodes again soon (ADR-0043)
	}
	if a.renewWoken.Load() && wait > time.Second {
		wait = time.Second // RenewNow before the long-poll: the next step (the renewal) soon
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	a.pollCancel.Store(&cancel)
	defer a.pollCancel.Store(nil)
	req := &apiv1.WatchConfigRequest{KnownManifestVersion: a.state.ManifestVersion, KnownDebugQueries: a.knownDebugQueries()}
	if b := a.currentBundle(); b != nil {
		req.KnownVersion, req.KnownHash = b.GetConfigVersion(), b.GetConfigHash()
	}
	if f, err := hex.DecodeString(a.state.FailedConfigHash); err == nil && len(f) > 0 {
		req.KnownHash = f // wait for a configuration other than the failed one
	}
	if a.refusedHash != nil {
		req.KnownHash = a.refusedHash // the node waits until it has another one than the refused one
	}
	if a.pending != nil {
		req.KnownHash = a.pending.GetConfigHash() // the node waits until it has another one
	}
	// Release 0.25.1 (ADR-0056): only when the applied bundle says so (the configuration agreement covers it), and the
	// node asks for them (an older node: the answer).
	if b := a.currentBundle(); b != nil && b.GetPathReports() && a.pathReports.Load() {
		req.Paths = a.localPaths()
	}
	req.Reports = a.dueReports(ctx, a.currentBundle()) // plan 65 §3.4
	var resp *connect.Response[apiv1.WatchConfigResponse]
	a.watchCalls.Add(1)
	ended := false
	err := c.agentCall(wctx, func(wctx context.Context, s apiv1connect.AgentServiceClient) error {
		var err error
		resp, err = s.WatchConfig(wctx, connect.NewRequest(req))
		if nodeEndedPoll(wctx, err) {
			ended = true // the node answered: not a reason for the next address (plan 69 E1)
			return nil
		}
		return err
	})
	if ended {
		return nil // the node ended the long-poll without an answer
	}
	if err != nil {
		if longPollEnded(ctx, wctx, err) {
			return nil // the long-poll ended without an answer
		}
		return err
	}
	// S-47: the node of this answer, before other calls (GetManifests, the debug answers) go to other nodes and change
	// lastNode; the agreement of ADR-0043 needs another node than this one.
	from, _ := a.lastNode.Load().(string)
	// ADR-0063: a node that is a non-voter (or removed) in the newest manifest of this agent and serves an older
	// manifest is an old voter after a recovery (a second cluster with an old state): not its answer.
	if from != "" && resp.Msg.GetLatestManifestVersion() < a.state.ManifestVersion &&
		a.oldVoter(from) {
		a.oldVoters.Store(from, a.opt.Now())
		a.log.Warn("a server node serves an older manifest and is not a voter of the newest one: the agent does not "+
			"use it (an old voter after a recovery?)", "node", from, "its_manifest", resp.Msg.GetLatestManifestVersion(),
			"manifest", a.state.ManifestVersion)
		a.lastNode.Store("")
		return fmt.Errorf("agent: node %s is an old voter (manifest %d, this agent has %d)", from,
			resp.Msg.GetLatestManifestVersion(), a.state.ManifestVersion)
	}
	a.checkClock(resp.Msg.GetServerTimeMs())
	a.pathReports.Store(resp.Msg.GetPathReports())
	a.reports.Store(resp.Msg.GetReports())
	a.sentReports(req.GetReports())
	a.answerDebug(ctx, c, resp.Msg)
	if resp.Msg.GetLatestManifestVersion() > a.state.ManifestVersion {
		var mr *connect.Response[apiv1.GetManifestsResponse]
		if err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
			var err error
			mr, err = s.GetManifests(ctx, connect.NewRequest(&apiv1.GetManifestsRequest{SinceVersion: a.state.ManifestVersion}))
			return err
		}); err != nil {
			return err
		}
		if err := a.addManifests(mr.Msg.GetManifests()); err != nil {
			return err
		}
		if err := a.saveState(); err != nil {
			return err
		}
	}
	if b := resp.Msg.GetConfig(); b != nil {
		if old := a.currentBundle(); old == nil || !bytes.Equal(old.GetConfigHash(), b.GetConfigHash()) {
			return a.consider(ctx, c, b, from)
		}
		a.pending, a.refusedHash = nil, nil // the node has the current configuration again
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
	a.lastReport.Store(a.opt.Now().UnixMilli())
	posture, _ := proto.Marshal(a.posture(version))
	err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: version,
			AgentVersion: Version, Rollback: rollbackReason != "", RollbackReason: rollbackReason, Posture: posture}))
		return err
	})
	if err != nil {
		a.log.Info("status report", "error", err)
	}
}

// ReportSoon makes the next step of the loop send the posture report (release 0.35: a change of the kill switch of
// Android).
func (a *Agent) ReportSoon() { a.lastReport.Store(0) }

// postureInterval is the time between two posture reports without a new configuration.
const postureInterval = time.Hour

// posture is the posture report (plans/10, plans/24): the advanced mode, the overrides in use, and the effective
// settings that differ from the catalogue.
func (a *Agent) posture(version uint64) *apiv1.Posture {
	b := a.currentBundle()
	o := a.loadOverrides()
	p := &apiv1.Posture{Advanced: o.Advanced, ConfigVersion: version, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Features: devfeature.Report(), KeyProtection: keyProtection(a.keys, a.opt.Dir)}
	if st, off := a.disconnected(); off {
		p.DisconnectedMs = st.SinceMs // ADR-0066: the last report before the silent disconnect
	}
	if a.opt.AndroidVpn != nil { // release 0.35 (plan 28)
		p.AndroidVpn = a.opt.AndroidVpn()
	}
	p.HostFirewall = a.hostFirewall()   // release 0.41 (plan 54)
	p.RouteOverlaps = a.routeOverlaps() // release 0.52 (questions 534, 535)
	a.reportedFirewall.Store(postureKey(p.HostFirewall, p.RouteOverlaps))
	p.Runs = a.runStates() // S-430
	a.reportedRuns.Store(runStatesKey(p.Runs))
	eff := a.effective(b, o)
	for _, d := range settings.Catalogue {
		e := eff[d.Key]
		if e.Source == "user" {
			p.Overrides = append(p.Overrides, &apiv1.Setting{Key: e.Key, Value: e.Value, Rule: e.Rule, Source: e.Source})
		}
		if e.Source != "default" || e.Rule != d.Rule {
			p.Settings = append(p.Settings, &apiv1.Setting{Key: e.Key, Value: e.Value, Rule: e.Rule, Source: e.Source})
		}
	}
	return p
}

// renewalSpread is the random part of the renewal time, as a part of the lifetime (plans/08, plans/18). The agent
// renews up to this much earlier than 1/4 (1/2) of the lifetime, never later: thus, after a renewal, the certificate
// is still valid for at least the outage budget (08 G4). The value of a certificate comes from its fingerprint: it
// is the same at each step and after a restart, and different for each certificate of the fleet. Thus, the
// certificates of a fleet that a node issued at the same time (for example, after an outage) are not renewed at
// the same time.
const renewalSpread = 0.05

// renewalTime returns the time to renew a certificate, and false if the certificate is missing or invalid (then it
// is due now).
func renewalTime(pemBytes []byte, fraction float64) (time.Time, bool) {
	if len(pemBytes) == 0 {
		return time.Time{}, false
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return time.Time{}, false
	}
	return pki.RenewalTime(c, fraction-renewalSpread*spread(c)), true
}

// due reports whether a certificate is missing, invalid, or after its renewal time.
func due(pemBytes []byte, now time.Time, fraction float64) bool {
	t, ok := renewalTime(pemBytes, fraction)
	return !ok || now.After(t)
}

// pollWait returns the time of the next long-poll: at most maxPoll, and not after the next renewal time or the
// time of the bootstrap fallback. Thus, the long-poll does not delay a renewal (08 G4).
func (a *Agent) pollWait(now time.Time) time.Duration {
	wait := maxPoll
	cur := a.currentCerts()
	var times []time.Time
	if t, ok := renewalTime(cur.operational, 0.25); ok {
		times = append(times, t)
	}
	if t, ok := renewalTime(cur.bootstrap, 0.5); ok {
		times = append(times, t)
	}
	if c, _, err := cert.UnmarshalCertificateFromPEM(cur.operational); err == nil {
		times = append(times, c.NotAfter().Add(-bootstrapMargin))
	}
	if t := a.serviceEarly.Next(); !t.IsZero() { // plan 71 §4: no server node could serve the last call
		times = append(times, t)
	}
	for _, t := range times {
		if d := t.Sub(now); d > 0 { // a time in the past was handled in this step
			wait = min(wait, max(d+time.Second, minPoll))
		}
	}
	return wait
}

// Limits of the long-poll of the agent.
const (
	maxPoll = 70 * time.Second // the node answers after 55 s
	minPoll = 5 * time.Second
)

// spread returns a value in [0, 1) from the fingerprint of c.
func spread(c cert.Certificate) float64 {
	fp, err := c.Fingerprint()
	if err != nil || len(fp) < 13 {
		return 0
	}
	n, err := strconv.ParseUint(fp[:13], 16, 64) // 52 bits
	if err != nil {
		return 0
	}
	return float64(n) / (1 << 52)
}

// ErrCertificatesExpired: no certificate of this device is valid, and no server node answered. The device was
// offline for longer than its bootstrap certificate is valid: it must join again.
var ErrCertificatesExpired = errors.New("the certificates of this device are expired and no server node answered " +
	"(the device was offline for longer than its bootstrap certificate is valid): connect to the internet and try " +
	"again, or join again")

// PrepareStart makes the host certificate of the current generation usable before Nebula starts (bug report of
// 2026-12-01: on Android the control loop runs only while the VPN is on, so the operational certificate can expire
// while the VPN is off, and Nebula then refuses to start). When the operational certificate is not usable, it does
// one renewal through the API (with the device signing key, not the certificate); when the renewal fails, the
// fallback of renew installs the bootstrap certificate. The caller limits the time with ctx.
func (a *Agent) PrepareStart(ctx context.Context) error {
	if a.state == nil {
		if err := a.Load(); err != nil {
			return err
		}
	}
	if usable(a.currentCerts().operational, a.opt.Now(), bootstrapMargin) {
		return nil
	}
	if err := a.renew(ctx, a.newClient()); err != nil {
		a.log.Warn("renewal before the start of Nebula", "error", err)
	}
	if host, _ := a.gens.Read("host.crt"); usable(host, a.opt.Now(), 0) {
		return nil
	}
	return ErrCertificatesExpired
}

// renew renews the operational certificate after 1/4 of its lifetime and the bootstrap certificate after 1/2
// (plans/18). A pending or quarantined device asks for the operational certificate until it is active. If the
// renewal fails and the operational certificate expires soon, the agent installs the bootstrap certificate (spike
// two-certs).
func (a *Agent) renew(ctx context.Context, c *client) error {
	now := a.opt.Now()
	cur := a.currentCerts()
	opDue, bootDue := due(cur.operational, now, 0.25), due(cur.bootstrap, now, 0.5)
	// A certificate of a removed node (its CA is not in the manifest, plans/23): the other hosts do not trust it.
	opDue = opDue || a.issuerRemoved(cur.operational)
	bootDue = bootDue || a.issuerRemoved(cur.bootstrap)
	// New groups (plans/01: a change of the groups gives a new certificate), or a new or changed gateway or exit node
	// (plans/24: the networks of its routes). At most once in unsafeRetry, so that a node that does not issue them
	// (an older release) does not get a renewal at each step.
	// Plan 77 §4.1 (review F8): a change of only an mg:epoch- group (an identity epoch of a group renews each device
	// of the group) renews after a random delay of up to epochDelay; each other change at once.
	unsafeChanged := false
	if !opDue && len(cur.operational) > 0 && now.Sub(a.unsafeTry) >= unsafeRetry {
		b := a.currentBundle()
		groups, epochWait := groupsMatch(cur.operational, b), false
		if !groups && epochOnly(cur.operational, b) {
			if a.epochRenewAt.IsZero() {
				a.epochRenewAt = now.Add(a.epochDelay())
				a.log.Info("the identity epoch of this device changed: renewal of the operational certificate later",
					"at", a.epochRenewAt)
			}
			epochWait = now.Before(a.epochRenewAt)
		} else {
			a.epochRenewAt = time.Time{}
		}
		if !groups && !epochWait {
			a.log.Info("the groups of this device changed: renewal of the operational certificate")
			a.unsafeTry, opDue = now, true
		} else if !unsafeMatch(cur.operational, b) {
			a.log.Info("the routes of this gateway changed: renewal of the operational certificate")
			a.unsafeTry, opDue, unsafeChanged = now, true, true
		}
	}
	// Plan 68 §4.6: RenewNow after a login renews at once; after a refusal by the limits the agent asks at most each
	// refusalRetry; the mark of connection.end_session stops the operational certificate until a login.
	force := a.renewForce.Swap(false)
	marked := a.accessEnded() > 0
	if marked && a.accessMark() == 0 {
		// S-550: no connection.end_session or no short limit (any more): the mark does not apply.
		if _, err := a.clearAccessMark(); err != nil {
			a.log.Warn("the mark of connection.end_session", "error", err)
		} else {
			a.log.Info("the mark of connection.end_session removed: the setting is off, or the limit is not short")
		}
		marked = false
	}
	probe := false // S-550: with the mark, a renewal without a certificate gives the current limit
	switch {
	case marked:
		opDue = false
		if probe = now.Sub(a.markProbeAt) >= markProbe || now.Before(a.markProbeAt); probe {
			a.markProbeAt = now
		}
	case force:
		opDue = true
	case a.retryLater(now):
		opDue, bootDue = false, false
		if err := a.fallbackToBootstrap(cur, now, errors.New("the server nodes refused the renewal")); err != nil {
			return err
		}
	}
	if !opDue && !bootDue && !probe {
		return nil
	}
	var resp *connect.Response[apiv1.RenewResponse]
	call := func(ctx context.Context, req *apiv1.RenewRequest) (*connect.Response[apiv1.RenewResponse], error) {
		if a.renewRPC != nil {
			r, err := a.renewRPC(ctx, c, req)
			if err == nil {
				err = a.checkRenewed(r.GetCerts(), cur, now)
			}
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(r), nil
		}
		var r *connect.Response[apiv1.RenewResponse]
		err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
			var err error
			if r, err = s.Renew(ctx, connect.NewRequest(req)); err == nil {
				err = a.checkRenewed(r.Msg.GetCerts(), cur, now)
			}
			return err
		})
		return r, err
	}
	resp, err := call(ctx, &apiv1.RenewRequest{Operational: !marked, Bootstrap: bootDue, Features: devfeature.Report()})
	if connect.CodeOf(err) == connect.CodePermissionDenied && bootDue && !marked {
		// Not active (pending, quarantined): only the bootstrap certificate.
		resp, err = call(ctx, &apiv1.RenewRequest{Bootstrap: true, Features: devfeature.Report()})
	}
	a.noteUpdate(err)
	a.noteRenewTry(err, now)
	if connect.CodeOf(err) == connect.CodePermissionDenied && !bootDue {
		return nil // not active; nothing to renew yet
	}
	a.m.renewals.WithLabelValues(result(err)).Inc()
	if err != nil && !bootDue && !opDue {
		a.log.Info("the question for the limit with the mark of connection.end_session", "error", err)
		return nil // only the question for the limit: no certificate is due
	}
	if err != nil {
		if werr := a.fallbackToBootstrap(cur, now, err); werr != nil {
			return werr
		}
		return err
	}
	a.checkClock(resp.Msg.GetServerTimeMs())
	a.mu.Lock() // release 0.28: the confirmation limit for the warning of the status (saved with the state below)
	a.state.ConfirmDueMs, a.state.UserDevice = resp.Msg.GetConfirmDueMs(), resp.Msg.GetUserDevice()
	// Plan 68 §4.10: the limit, its layer and the owner (a node before release 0.55 sends none).
	a.state.ConfirmLimitMs, a.state.ConfirmLayer = resp.Msg.GetConfirmLimitMs(), resp.Msg.GetConfirmLayer()
	a.state.OwnerLogin = resp.Msg.GetOwnerLogin()
	a.mu.Unlock()
	next := cur
	if b := resp.Msg.GetCerts().GetBootstrapCert(); len(b) > 0 {
		next.bootstrap = b
	}
	if o := resp.Msg.GetCerts().GetOperationalCert(); len(o) > 0 {
		next.operational = o
	}
	a.state.DeviceState = storedState(resp.Msg.GetState())
	if err := a.saveState(); err != nil {
		return err
	}
	if marked && a.accessMark() == 0 {
		a.renewWoken.Store(true) // S-550: the limit is not short any more; the next step removes the mark and renews
	}
	if bytes.Equal(next.bootstrap, cur.bootstrap) && bytes.Equal(next.operational, cur.operational) {
		return nil
	}
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	if _, err = a.writeGeneration(b, next); err != nil {
		return err
	}
	if unsafeChanged && !bytes.Equal(next.operational, cur.operational) && !a.reloadPending.Load() {
		if n := a.closeDeviceTunnels(b); n > 0 {
			a.log.Info("tunnels to the devices closed: they handshake again with the new networks of the certificate",
				"tunnels", n)
		}
	}
	return nil
}

// checkRenewed checks the certificates of a renewal answer (S-622): each one is for the Nebula key of the device (the
// key of the current certificates; a renewal does not change it), a CA of the manifest chain signed it, and it is
// valid at now. A false answer is an error of that node (Unavailable): the agent asks the next node and keeps its
// certificates.
func (a *Agent) checkRenewed(b *apiv1.CertBundle, cur certs, now time.Time) error {
	a.mu.Lock()
	chain := a.chain
	a.mu.Unlock()
	if chain == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("the renewal: no manifest chain"))
	}
	pub := certKey(cur.operational)
	if pub == nil {
		pub = certKey(cur.bootstrap)
	}
	if pub == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("the renewal: no current certificate"))
	}
	bundle := chain.CABundlePEM()
	for kind, crt := range map[string][]byte{"bootstrap": b.GetBootstrapCert(), "operational": b.GetOperationalCert()} {
		if len(crt) == 0 {
			continue
		}
		if err := pki.CheckIssued(crt, pub, bundle, now); err != nil {
			return connect.NewError(connect.CodeUnavailable, fmt.Errorf("the renewal: the %s certificate: %w", kind, err))
		}
	}
	return nil
}

// certKey returns the public key of a certificate (nil: none).
func certKey(pemBytes []byte) []byte {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return nil
	}
	return c.PublicKey()
}

// fallbackToBootstrap installs the bootstrap certificate when the renewal failed (err) and the operational certificate
// expires (spike two-certs).
func (a *Agent) fallbackToBootstrap(cur certs, now time.Time, err error) error {
	if len(cur.operational) == 0 || usable(cur.operational, now, bootstrapMargin) {
		return nil
	}
	if host, _ := a.gens.Read("host.crt"); bytes.Equal(host, cur.bootstrap) {
		return nil
	}
	a.log.Warn("renewal failed and the operational certificate expires: bootstrap certificate installed", "error", err)
	a.m.fallbacks.Inc()
	if b := a.currentBundle(); b != nil {
		if _, werr := a.writeGeneration(b, cur); werr != nil {
			return werr
		}
	}
	return nil
}

// closeDeviceTunnels closes the tunnels of this host to the devices (not to the server nodes of b) and returns their
// number. After a renewal that changed the unsafe networks of a gateway or an exit node (plan 31): the peers keep the
// certificate of the tunnel, and their Nebula does not send to a network that it does not have; Nebula handshakes
// again only on incoming traffic. A closed tunnel makes a new handshake with the new certificate.
func (a *Agent) closeDeviceTunnels(b *apiv1.ConfigBundle) int {
	tunnels, err := a.nebula.Hostmap()
	if err != nil {
		a.log.Info("tunnels not closed after the new networks of the certificate", "error", err)
		return 0
	}
	nodes := map[string]bool{}
	for _, n := range b.GetServerNodes() {
		nodes[n.GetIp4()] = true
	}
	closed := 0
outer:
	for _, t := range tunnels {
		if len(t.VpnAddrs) == 0 {
			continue
		}
		for _, addr := range t.VpnAddrs {
			if nodes[addr] {
				continue outer
			}
		}
		if err := a.nebula.CloseTunnel(t.VpnAddrs[0]); err != nil {
			a.log.Info("tunnel not closed", "peer", t.VpnAddrs[0], "error", err)
			continue
		}
		closed++
	}
	return closed
}

// unsafeRetry is the shortest time between two renewals for the unsafe networks of a gateway.
const unsafeRetry = time.Minute

// unsafeMatch reports whether the unsafe networks of the certificate are the networks of the gateway routes of the
// bundle (plans/24). Without a bundle or a valid certificate, there is nothing to compare: true.
func unsafeMatch(pemBytes []byte, b *apiv1.ConfigBundle) bool {
	if b == nil {
		return true
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return true
	}
	want := map[netip.Prefix]bool{}
	if b.GetExitNode() {
		want[netip.MustParsePrefix("0.0.0.0/0")], want[netip.MustParsePrefix("::/0")] = true, true
	}
	for _, r := range b.GetGatewayRoutes() {
		for _, s := range r.GetCidrs() {
			if p, err := netip.ParsePrefix(s); err == nil {
				want[p] = true
			}
		}
	}
	got := map[netip.Prefix]bool{}
	for _, p := range c.UnsafeNetworks() {
		got[p] = true
	}
	return maps.Equal(want, got)
}

// groupsMatch reports whether the certificate has the groups of the bundle. A bundle without groups (a server node
// of an older release) matches.
func groupsMatch(pemBytes []byte, b *apiv1.ConfigBundle) bool {
	if len(b.GetCertGroups()) == 0 {
		return true
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return true
	}
	return slices.Equal(slices.Sorted(slices.Values(c.Groups())), b.GetCertGroups())
}

// epochDelay is the longest delay of a renewal after a change of only an mg:epoch- group (plan 77 §4.1).
const epochDelay = 10 * time.Minute

// epochDelay returns the random delay of a renewal after a change of only an mg:epoch- group: [0, epochDelay).
func (a *Agent) epochDelay() time.Duration {
	if a.epochJitter != nil {
		return a.epochJitter()
	}
	return time.Duration(rand.Int64N(int64(epochDelay)))
}

// epochOnly reports whether the groups of the certificate and of the bundle are the same without the mg:epoch- groups
// (only an identity epoch changed).
func epochOnly(pemBytes []byte, b *apiv1.ConfigBundle) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return false
	}
	without := func(groups []string) []string {
		var out []string
		for _, g := range groups {
			if !strings.HasPrefix(g, pki.GroupEpochPrefix) {
				out = append(out, g)
			}
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(without(c.Groups()), without(b.GetCertGroups()))
}

// issuerRemoved reports whether the CA of the certificate is not in the current manifest (RemoveNode, plans/23).
func (a *Agent) issuerRemoved(pemBytes []byte) bool {
	if len(pemBytes) == 0 {
		return false
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return false
	}
	a.mu.Lock()
	var nodes []*signv1.ManifestNode
	if a.chain != nil {
		nodes = a.chain.Current().GetNodes()
	}
	a.mu.Unlock()
	if len(nodes) == 0 {
		return false
	}
	for _, n := range nodes {
		for _, pem := range manifest.NodeCAs(n) {
			ca, _, err := cert.UnmarshalCertificateFromPEM(pem)
			if err != nil {
				continue
			}
			if fp, err := ca.Fingerprint(); err == nil && fp == c.Issuer() {
				return false
			}
		}
	}
	return true
}

// longPollMargin: a deadline_exceeded of the node in this time before the deadline of the long-poll is its normal end.
const longPollMargin = time.Second

// nodeEndedPoll reports whether the node ended the long-poll wctx normally: it answered deadline_exceeded (at the end
// of the deadline that it got in the timeout header) before the timer of wctx fired, but near its deadline. Then the
// agent must not try the next address: that address can fail at once (no route), and its error then hides the normal
// end. A deadline_exceeded long before the deadline (for example from a proxy) still goes to the next address, and so
// does a local timeout (the dialer; SR-2026-12-26b, S-582): only an error that the node sent is its end.
func nodeEndedPoll(wctx context.Context, err error) bool {
	dl, ok := wctx.Deadline()
	return ok && wctx.Err() == nil && connect.CodeOf(err) == connect.CodeDeadlineExceeded &&
		connect.IsWireError(err) && time.Until(dl) <= longPollMargin
}

// longPollEnded reports whether err is the normal end of the long-poll wctx, while the caller's ctx is still valid:
// the time of wctx ended, or the server answered deadline_exceeded (it knows the deadline from the timeout header,
// and its answer can come before the timer of the client fires).
func longPollEnded(ctx, wctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return wctx.Err() != nil || connect.CodeOf(err) == connect.CodeDeadlineExceeded
}

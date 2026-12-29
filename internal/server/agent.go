package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
)

type agentService struct{ s *Server }

// WatchConfig is the long-poll of the agent (plans/18). It returns at once when the configuration of the device
// differs from known_hash, else when it changes, or after MaxWait with an empty configuration.
func (a *agentService) WatchConfig(ctx context.Context, req *connect.Request[apiv1.WatchConfigRequest]) (*connect.Response[apiv1.WatchConfigResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	timer := time.NewTimer(s.cfg.MaxWait)
	defer timer.Stop()
	newer, done := s.polls.begin(id) // S-04: at most maxPollsPerDevice long-polls of a device
	defer done()
	reports := s.pathReportsOn(ctx) // release 0.25 (plan 34, ADR-0056): the paths of the device, when the setting is on
	if reports {
		s.keepDevicePaths(id, req.Msg.GetPaths())
	}
	takes := s.reportsOn(ctx) // release 0.53 (plan 65 §3.4): the reports of the device
	if takes {
		s.takeReports(ctx, id, req.Msg.GetReports())
	}
	for {
		changed := s.cfg.Raft.Changed() // before the read: no change is lost
		snap, err := s.config(ctx)
		if err != nil {
			return nil, err
		}
		b := s.bundleFor(snap, id)
		if b == nil {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the device has no configuration"))
		}
		resp := &apiv1.WatchConfigResponse{LatestManifestVersion: snap.manifestVersion, ServerTimeMs: s.cfg.Now().UnixMilli(),
			PathReports: reports, Reports: takes}
		// The debug mode (release 0.17): the open queries of the device, and the end of its session.
		if resp.DebugQueries, err = s.debugQueries(ctx, id); err != nil {
			return nil, err
		}
		if err := s.debugSession(ctx, id, resp); err != nil {
			return nil, err
		}
		newQuery := slices.ContainsFunc(resp.DebugQueries, func(q *apiv1.DebugQueryInfo) bool {
			return !slices.Contains(req.Msg.GetKnownDebugQueries(), q.GetId())
		})
		if !bytes.Equal(b.GetConfigHash(), req.Msg.GetKnownHash()) || snap.manifestVersion > req.Msg.GetKnownManifestVersion() {
			resp.Config = b
			return connect.NewResponse(resp), nil
		}
		if newQuery {
			return connect.NewResponse(resp), nil
		}
		select {
		case <-changed:
		case <-newer: // a newer long-poll of the device ends this one (as after MaxWait)
			resp.ServerTimeMs = s.cfg.Now().UnixMilli()
			return connect.NewResponse(resp), nil
		case <-timer.C:
			resp.ServerTimeMs = s.cfg.Now().UnixMilli() // the time of the answer (plans/08: clock check)
			return connect.NewResponse(resp), nil
		case <-ctx.Done():
			return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
	}
}

// Renew issues new certificates (plans/02, plans/18): the operational certificate only for an active device, the
// bootstrap certificate also for a pending or quarantined device.
func (a *agentService) Renew(ctx context.Context, req *connect.Request[apiv1.RenewRequest]) (*connect.Response[apiv1.RenewResponse], error) {
	s := a.s
	// Each device has a rate limit on renewals, also on the fallback renewal (plans/02).
	if wait := s.limits.renew.Allow(deviceFrom(ctx).id, s.cfg.Now()); wait > 0 {
		s.log.Info("renewal rate limit", "device", deviceFrom(ctx).id)
		s.metrics.limited.WithLabelValues("renew").Inc()
		s.metrics.renewals.WithLabelValues("rate_limited").Inc()
		return nil, tooMany(wait)
	}
	resp, err := a.renew(ctx, req)
	if isIdleRefusal(err) { // plan 68 §4.6 (SEC-08): a refusal by the limits takes no token
		s.refundRefusal(deviceFrom(ctx).id)
	}
	s.metrics.renewals.WithLabelValues(result(err)).Inc()
	return resp, err
}

func (a *agentService) renew(ctx context.Context, req *connect.Request[apiv1.RenewRequest]) (*connect.Response[apiv1.RenewResponse], error) {
	s := a.s
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, view, deviceFrom(ctx).id)
	if err != nil {
		return nil, err
	}
	if req.Msg.GetOperational() && d.state != "active" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the device is "+d.state+", not active"))
	}
	if err := s.checkStaleness(ctx, d.outageBudget); err != nil {
		return nil, err
	}
	// Plan 73 §12: an instance of a suspended class gets no certificate.
	var suspended bool
	if err := view.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workload_instances i JOIN workload_classes w
		ON w.id = i.class_id WHERE i.device_id = ? AND w.state = 'suspended')`, d.id).Scan(&suspended); err != nil {
		return nil, err
	}
	if suspended {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the workload class is suspended"))
	}
	if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
		return nil, err
	}
	// Release 0.28 (plan 35, ADR-0059): an idle device, or a device with a confirmation due, gets no certificate until
	// its owner logs in on it (a user device) or an admin confirms it (a service device).
	idle, err := s.checkIdle(ctx, view, d)
	if err != nil {
		return nil, err
	}
	certs, err := s.issue(ctx, n, d, req.Msg.GetBootstrap(), req.Msg.GetOperational())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.RenewResponse{Certs: certs, State: stateOf[d.state], ServerTimeMs: s.cfg.Now().UnixMilli(),
		ServiceidKey: d.serviceIDKey}
	if idle != nil {
		resp.IdleAtMs, resp.ConfirmDueMs, resp.UserDevice = idle.IdleAtMs, idle.ConfirmDueMs, idle.UserDevice
		// Plan 68 §4.10: the limit and its layer for the texts of the agent, and the owner (USE-18).
		if idle.Started {
			resp.ConfirmLimitMs, resp.ConfirmLayer = idle.Confirm.Milliseconds(), idle.ConfirmLayer
		}
		if idle.UserDevice {
			_ = view.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, idle.Owner).Scan(&resp.OwnerLogin)
		}
	}
	return connect.NewResponse(resp), nil
}

func (a *agentService) GetManifests(ctx context.Context, req *connect.Request[apiv1.GetManifestsRequest]) (*connect.Response[apiv1.GetManifestsResponse], error) {
	m, err := a.s.manifests(ctx, req.Msg.GetSinceVersion())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetManifestsResponse{Manifests: m}
	if get := a.s.freshness.Load(); get != nil {
		resp.Freshness = (*get)()
	}
	return connect.NewResponse(resp), nil
}

// RotateKeys applies a key rotation of the calling device (plans/02, plans/16) and issues certificates for the
// new Nebula key. The old key signed the request; the FSM checks the signatures of the old and the new key.
func (a *agentService) RotateKeys(ctx context.Context, req *connect.Request[apiv1.RotateKeysRequest]) (*connect.Response[apiv1.RotateKeysResponse], error) {
	s := a.s
	dev := deviceFrom(ctx)
	if wait := s.limits.renew.Allow(dev.id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	r := &signv1.RotateDeviceKeys{}
	if err := proto.Unmarshal(req.Msg.GetRotation().GetBody(), r); err != nil || r.GetDeviceId() != dev.id {
		return nil, invalid("the rotation is not for this device")
	}
	if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
		return nil, err
	}
	// S-23: an idle device gets no certificate here either (before the rotation changes the state).
	if before, err := loadDevice(ctx, s.cfg.State, dev.id); err != nil {
		return nil, err
	} else if _, err := s.checkIdle(ctx, s.cfg.State, before); err != nil {
		s.refundRefusal(dev.id) // plan 68 §4.6: no token for the refusal
		return nil, err
	}
	payload, err := proto.Marshal(&raftv1.RotateDeviceKeys{Rotation: req.Msg.GetRotation(), TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ROTATE_DEVICE_KEYS,
		Payload: payload, Signer: dev.id})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		s.log.Info("key rotation refused", "device", dev.id, "error", err)
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, s.cfg.State, dev.id)
	if err != nil {
		return nil, err
	}
	certs, err := s.issue(ctx, n, d, true, true)
	if err != nil {
		return nil, err
	}
	s.log.Info("keys rotated", "device", dev.id, "key_epoch", d.keyEpoch)
	s.audit(ctx, dev.id, auditKeysRotated, dev.id, map[string]any{"key_epoch": d.keyEpoch})
	return connect.NewResponse(&apiv1.RotateKeysResponse{Certs: certs}), nil
}

// ReportStatus records the report of the agent. It is informational only (ADR-0014).
func (a *agentService) ReportStatus(ctx context.Context, req *connect.Request[apiv1.ReportStatusRequest]) (*connect.Response[apiv1.ReportStatusResponse], error) {
	m := req.Msg
	id := deviceFrom(ctx).id
	a.s.log.Info("agent status", "device", id, "config_version", m.GetAppliedConfigVersion(),
		"rollback", m.GetRollback(), "reason", m.GetRollbackReason(), "agent", m.GetAgentVersion(), "nebula", m.GetNebulaVersion())
	switch {
	case !m.GetRollback():
	case a.s.limits.report.Allow(id, a.s.cfg.Now()) > 0:
		// A device can not fill the audit log; the operational log has the report.
		a.s.metrics.limited.WithLabelValues("report").Inc()
	default:
		// Informational: the device reports it (ADR-0014). The reason is text of the device: clip it.
		go func() { // release 0.33 (plan 41 §2.3): a webhook event, best effort
			actx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			a.s.RecordAlert(actx, fsm.EventConfigRollback, id)
		}()
		a.s.audit(ctx, id, auditConfigRollback, id, map[string]any{"config_version": m.GetAppliedConfigVersion(),
			"reason": clip(m.GetRollbackReason())})
	}
	// The posture report (plans/24, question 109): informational only; the last one of each device. The report of the
	// proxy of a Kubernetes publication (plan 66 §4) only with the gate k8s/identity: a node of an older release would
	// count it as an active device of the device features.
	if p := m.GetPosture(); len(p) > 0 && a.s.postureAccepted(ctx, id) {
		if err := a.s.recordPosture(ctx, id, p, m.GetAgentVersion()); err != nil {
			a.s.log.Info("posture report not recorded", "device", id, "error", err)
		}
	}
	// A canary of a staged rollout (plans/08 G7).
	a.s.canaryReport(ctx, id, m.GetAppliedConfigVersion(), m.GetRollback(), m.GetRollbackReason())
	return connect.NewResponse(&apiv1.ReportStatusResponse{}), nil
}

// postureAccepted reports whether the node records the posture report of the device: not for the proxy of a
// Kubernetes publication before the gate k8s/identity.
func (s *Server) postureAccepted(ctx context.Context, device string) bool {
	var proxy, gate int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM k8s_proxies WHERE device_id = ?),
		EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)`, device, fsm.FeatureK8sIdentity).Scan(&proxy,
		&gate); err != nil {
		s.log.Info("posture report not recorded", "device", device, "error", err)
		return false
	}
	return proxy == 0 || gate == 1
}

const (
	// clockTolerance is the largest step back of the clock of the node that does not count: a correction of the time
	// server, or a confirmation between two reads of the clock.
	clockTolerance = 10 * time.Second
	// unknownStaleness is the staleness of a node whose clock is before the last confirmation: above each limit.
	unknownStaleness = 100 * 365 * 24 * time.Hour
)

// staleness returns the time since the state of this node was confirmed current (plans/08 G3). When the clock of the
// node went back before that confirmation, the time is not known: unknownStaleness (S-591; not 0: else the node renews
// from an old state until its clock is at the confirmation again).
func (s *Server) staleness() time.Duration {
	if s.cfg.Fresh == nil {
		return 0
	}
	st := s.cfg.Now().Sub(s.cfg.Fresh())
	if st < -clockTolerance {
		return unknownStaleness
	}
	return max(st, 0)
}

// checkStaleness refuses a device certificate when the state of this node is older than max_replica_staleness
// (plans/08 G3): the node can not know the revocations after that time. Unavailable: the agent tries another node.
func (s *Server) checkStaleness(ctx context.Context, outageBudget time.Duration) error {
	var setting int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT max_replica_staleness_ms FROM networks`).Scan(&setting); err != nil {
		return err
	}
	limit := time.Duration(setting) * time.Millisecond
	switch setting {
	case -1:
		return nil
	case 0:
		limit = outageBudget
	}
	if st := s.staleness(); st > limit && (s.cfg.Recheck == nil || !s.cfg.Recheck()) {
		if st == unknownStaleness {
			s.log.Warn("renewal refused: the clock of this node is before the last confirmation of its state",
				"confirmed", s.cfg.Fresh().UTC().Format(time.RFC3339))
			return connect.NewError(connect.CodeUnavailable, errors.New("the clock of this server node went back, and its "+
				"state is not confirmed since then: try another node"))
		}
		s.log.Warn("renewal refused: the state of this node is stale", "staleness", st.Round(time.Second), "limit", limit)
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("the state of this server node is stale "+
			"(not confirmed for %s, limit %s): try another node", st.Round(time.Second), limit))
	}
	return nil
}

// recordPosture keeps the posture report of a device in the local log (the last one); the replicator sends it.
func (s *Server) recordPosture(ctx context.Context, device string, posture []byte, agentVersion string) error {
	if len(posture) > fsm.MaxPostureSize {
		return fmt.Errorf("posture of %d bytes", len(posture))
	}
	ps := &apiv1.Posture{}
	if err := proto.Unmarshal(posture, ps); err != nil {
		return err
	}
	// The version of the agent (release 0.19, plan 33): from the status report; text of the device: clip it.
	if v := clip(agentVersion); v != "" && v != ps.GetAgentVersion() {
		ps.AgentVersion = v
		var err error
		if posture, err = proto.Marshal(ps); err != nil {
			return err
		}
	}
	now := s.cfg.Now().UnixMilli()
	payload, err := proto.Marshal(&raftv1.DevicePosture{DeviceId: device, ReportedMs: now, Posture: posture})
	if err != nil {
		return err
	}
	if _, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_postures VALUES (?, ?, ?, NULL)
		ON CONFLICT (device_id) DO UPDATE SET payload = excluded.payload, reported_ms = excluded.reported_ms,
			replicated_ms = NULL`, device, payload, now); err != nil {
		return err
	}
	s.kickLogs()
	return nil
}

// maxPollsPerDevice is the number of parallel WatchConfig long-polls of one device (S-04 of the review of
// 2026-11-29): an agent has one; two leave room for a restart, whose old request can still wait.
const maxPollsPerDevice = 2

// polls are the running long-polls of each device, the oldest first.
type polls struct {
	mu sync.Mutex
	m  map[string][]chan struct{}
}

// devices returns the devices with an open long-poll (plan 33).
func (p *polls) devices() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.m))
	for d := range p.m {
		out = append(out, d)
	}
	return out
}

// begin registers a long-poll of the device. newer closes when a newer long-poll ends this one; done removes it.
func (p *polls) begin(device string) (newer <-chan struct{}, done func()) {
	ch := make(chan struct{})
	p.mu.Lock()
	if p.m == nil {
		p.m = map[string][]chan struct{}{}
	}
	list := append(p.m[device], ch)
	for len(list) > maxPollsPerDevice {
		close(list[0])
		list = list[1:]
	}
	p.m[device] = list
	p.mu.Unlock()
	return ch, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		l := p.m[device]
		if i := slices.Index(l, ch); i >= 0 {
			l = slices.Delete(l, i, i+1)
		}
		if len(l) == 0 {
			delete(p.m, device)
		} else {
			p.m[device] = l
		}
	}
}

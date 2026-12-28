package server

// The device features (release 0.16, plans/23, question 174): the hourly step of the leader, the check of the
// features of a device before a certificate, the list for the admins, and the gauges for the alert.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"google.golang.org/protobuf/proto"
)

// ErrUpdateNecessary is the reason of a refusal: the device lacks an enabled device feature.
var ErrUpdateNecessary = errors.New("update necessary")

// checkDeviceFeatures refuses a certificate for a device that lacks an enabled device feature: the server nodes do
// not make the old format any more (FailedPrecondition; the agent tells its user to update). The device reports its
// features itself, and GetEnrollmentStatus does not check them: this is for compatibility, not a security control.
func (s *Server) checkDeviceFeatures(ctx context.Context, have []string) error {
	active, err := fsm.ActiveDeviceFeatures(ctx, s.cfg.State)
	if err != nil {
		return err
	}
	var lack []string
	for _, f := range active {
		if f.GetPhase() == "enabled" && !slices.Contains(have, f.GetName()) {
			lack = append(lack, f.GetName())
		}
	}
	if len(lack) == 0 {
		return nil
	}
	return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: this agent lacks %s; install the new "+
		"release of Magrathea", ErrUpdateNecessary, strings.Join(lack, ", ")))
}

// DeviceFeatureStep submits the newest freshness statement of the voters as the time of the next step of the
// device features (fsm.applyDeviceFeatureStep). The leader calls it; a statement goes only once. It reports
// whether it submitted a step.
func (s *Server) DeviceFeatureStep(ctx context.Context) (bool, error) {
	if len(devfeature.Features) == 0 {
		return false, nil
	}
	get := s.freshness.Load()
	if get == nil {
		return false, nil
	}
	stmt := (*get)()
	if stmt == nil {
		return false, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	at, err := freshness.Verify(stmt, manifest.Fingerprint(chain.Signed(0)[0]), chain.Current())
	if err != nil || at.UnixMilli() <= s.featureStepped.Load() {
		return false, nil
	}
	_, _, last, err := fsm.DeviceFeatureSettings(ctx, s.cfg.State)
	if err != nil {
		return false, err
	}
	if at.UnixMilli() <= last {
		s.featureStepped.Store(last)
		return false, nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_DEVICE_FEATURE_STEP,
		&raftv1.DeviceFeatureStep{Freshness: stmt, Features: devfeature.Features})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	s.featureStepped.Store(at.UnixMilli())
	if res.Rejected() {
		return false, fmt.Errorf("the step of the device features: %s", res.Reason)
	}
	return true, nil
}

// ListFeatures returns the features of the node gate that are not base features, and the device features.
func (a *adminService) ListFeatures(ctx context.Context, _ *connect.Request[apiv1.ListFeaturesRequest]) (*connect.Response[apiv1.ListFeaturesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	resp := &apiv1.ListFeaturesResponse{}
	nodes, err := fsm.NodeFeatureStates(ctx, s.cfg.State)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		resp.NodeFeatures = append(resp.NodeFeatures, &apiv1.NodeFeature{Name: n.Name, Enabled: n.Enabled,
			LackingNodes: n.Lacking})
	}
	quota, grace, step, err := fsm.DeviceFeatureSettings(ctx, s.cfg.State)
	if err != nil {
		return nil, err
	}
	resp.QuotaPercent, resp.GraceMs, resp.StepMs = uint32(quota), grace.Milliseconds(), step
	now := s.cfg.Now().UnixMilli()
	states, active, err := fsm.DeviceFeatureStates(ctx, s.cfg.State, now)
	if err != nil {
		return nil, err
	}
	resp.ActiveDevices = uint32(active)
	for _, st := range states {
		resp.DeviceFeatures = append(resp.DeviceFeatures, &apiv1.DeviceFeatureState{Name: st.Name, Phase: st.Phase,
			Held: st.Held, DevicesWith: uint32(st.With), NoticeMs: st.NoticeMs, DeadlineMs: st.DeadlineMs,
			EnabledMs: st.EnabledMs, LackingDevices: st.Lacking})
	}
	if resp.NodeVersions, err = versionCounts(ctx, s.cfg.State, `SELECT coalesce(v.binary_version, ''), count(*) FROM nodes n
		LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active' GROUP BY 1 ORDER BY 1 DESC`); err != nil {
		return nil, err
	}
	// The agent version is in the posture blob: count it here.
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT p.posture FROM devices d LEFT JOIN device_postures p ON p.device_id = d.id
		WHERE d.state = 'active'`)
	if err != nil {
		return nil, err
	}
	agents := map[string]uint32{}
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			rows.Close()
			return nil, err
		}
		ps := &apiv1.Posture{}
		_ = proto.Unmarshal(blob, ps)
		agents[validAgentVersion(ps.GetAgentVersion())]++ // S-383: a text of the device
	}
	rows.Close()
	for _, v := range slices.Backward(slices.Sorted(maps.Keys(agents))) {
		resp.AgentVersions = append(resp.AgentVersions, &apiv1.VersionCount{Version: v, Count: agents[v]})
	}
	return connect.NewResponse(resp), nil
}

// versionCounts reads rows of (version, count).
func versionCounts(ctx context.Context, q *sql.DB, query string) ([]*apiv1.VersionCount, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.VersionCount
	for rows.Next() {
		v := &apiv1.VersionCount{}
		if err := rows.Scan(&v.Version, &v.Count); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

var (
	featureLackingDesc = prometheus.NewDesc("magrathea_device_feature_lacking",
		"Active devices without a device feature in the phase notice (question 174): they drop out after the deadline.",
		[]string{"feature"}, nil)
	featureDeadlineDesc = prometheus.NewDesc("magrathea_device_feature_deadline_seconds",
		"Seconds until a device feature in the phase notice is enabled (question 174).", []string{"feature"}, nil)
)

// collectDeviceFeatures adds the gauges of the device features in the phase notice.
func (s *Server) collectDeviceFeatures(ctx context.Context, ch chan<- prometheus.Metric) {
	now := s.cfg.Now()
	states, active, err := fsm.DeviceFeatureStates(ctx, s.cfg.State, now.UnixMilli())
	if err != nil {
		return
	}
	for _, st := range states {
		if st.Phase != "notice" {
			continue
		}
		ch <- prometheus.MustNewConstMetric(featureLackingDesc, prometheus.GaugeValue, float64(active-st.With), st.Name)
		left := time.UnixMilli(st.DeadlineMs).Sub(now).Seconds()
		ch <- prometheus.MustNewConstMetric(featureDeadlineDesc, prometheus.GaugeValue, left, st.Name)
	}
}

// DeviceExpiryStep submits the newest freshness statement of the voters as the time of the next step of the
// lifecycle of new devices (release 0.17, plans/29: the end of auto-restricted, the pending expiry). The leader
// calls it; a statement goes only once. It reports whether it submitted a step.
func (s *Server) DeviceExpiryStep(ctx context.Context) (bool, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/34/1"); err != nil || !on {
		return false, err
	}
	get := s.freshness.Load()
	if get == nil {
		return false, nil
	}
	stmt := (*get)()
	if stmt == nil {
		return false, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	at, err := freshness.Verify(stmt, manifest.Fingerprint(chain.Signed(0)[0]), chain.Current())
	if err != nil || at.UnixMilli() <= s.expiryStepped.Load() {
		return false, nil
	}
	var last int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT device_expiry_step_ms FROM networks`).Scan(&last); err != nil {
		return false, err
	}
	if at.UnixMilli() <= last {
		s.expiryStepped.Store(last)
		return false, nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_DEVICE_EXPIRY_STEP,
		&raftv1.DeviceExpiryStep{Freshness: stmt})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	s.expiryStepped.Store(at.UnixMilli())
	if res.Rejected() {
		return false, fmt.Errorf("the step of the device lifecycle: %s", res.Reason)
	}
	return true, nil
}

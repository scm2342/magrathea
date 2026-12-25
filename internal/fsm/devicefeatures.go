package fsm

// The device features (release 0.16, plans/23, question 174). A device feature is a format between the server nodes
// and the agents that can only change when the devices have the new agent. The agents report their device features
// (Posture.features, RenewRequest.features). A device feature goes through three phases:
//   - waiting: the node gate has it (all active nodes know it), but fewer than the quota of the active devices
//     report it;
//   - notice: the quota was reached; the agents that lack it tell their users to update before the deadline (the
//     time of the notice plus the grace period);
//   - enabled: the deadline passed; the server nodes stop the old format, and a device without the feature gets no
//     certificate. Enabled stays (a ratchet).
// The leader submits DeviceFeatureStep each hour with the freshness statement of the voters: the time of a
// majority of the voters, not the clock of one node.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/freshness"
	"google.golang.org/protobuf/proto"
)

const (
	// DeviceFeatureWindow: the quota counts the active devices with a posture report in this window.
	DeviceFeatureWindow = 30 * 24 * time.Hour
	// DefaultDeviceFeatureQuota and DefaultDeviceFeatureGrace are the defaults of the network (migration 29).
	DefaultDeviceFeatureQuota = 90
	DefaultDeviceFeatureGrace = 240 * time.Hour
	// MinDeviceFeatureGrace is the shortest grace period.
	MinDeviceFeatureGrace = 24 * time.Hour
	// maxReportedFeatures limits the features of one posture.
	maxReportedFeatures = 256
)

// isDeviceFeature reports whether f is a device feature of this binary.
func isDeviceFeature(f string) bool { return slices.Contains(devfeature.Features, f) }

// postureFeatures returns the device features of a posture as stored text (one name per line, sorted, without
// duplicates), or a rejection.
func postureFeatures(ps *apiv1.Posture) (string, error) {
	fs := ps.GetFeatures()
	if len(fs) > maxReportedFeatures {
		return "", reject("%d features in a posture (at most %d)", len(fs), maxReportedFeatures)
	}
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		if f == "" || len(f) > 64 || strings.ContainsAny(f, "\n\r") {
			return "", reject("a malformed feature name in a posture")
		}
		out = append(out, f)
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "\n"), nil
}

// applyDeviceFeatureStep moves the device features to their next phase.
func applyDeviceFeatureStep(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.DeviceFeatureStep{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed DeviceFeatureStep")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	at, err := freshness.Verify(p.GetFreshness(), a.cfg.NetworkFingerprint, chain.Current())
	if err != nil {
		return reject("the freshness statement: %v", err)
	}
	now := at.UnixMilli()
	var last int64
	var quota int
	var grace int64
	if err := a.tx.QueryRowContext(ctx, `SELECT device_feature_step_ms, device_feature_quota, device_feature_grace_ms
		FROM networks WHERE id = ?`, net.id).Scan(&last, &quota, &grace); err != nil {
		return err
	}
	if now <= last {
		return reject("the freshness statement (%d) is not newer than the last step (%d)", now, last)
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET device_feature_step_ms = ? WHERE id = ?`, now, net.id); err != nil {
		return err
	}
	names := slices.Clone(p.GetFeatures())
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > maxReportedFeatures {
		return reject("%d features in the step", len(names))
	}
	reports, active, err := deviceFeatureReports(ctx, a.tx, net.id, now)
	if err != nil {
		return err
	}
	for _, f := range names {
		if !strings.HasPrefix(f, "device/") {
			return reject("%q is not a device feature", f)
		}
		// Only a feature of the node gate: all active nodes know it, thus all nodes decide the same.
		if lack, err := featureLack(ctx, a, f); err != nil {
			return err
		} else if len(lack) > 0 {
			continue
		}
		st, err := loadDeviceFeature(ctx, a.tx, net.id, f)
		if err != nil {
			return err
		}
		if st.held || st.phase == "enabled" {
			continue
		}
		// Question 384: the device features of the grants stay where they are until the first document of their type,
		// so that a network without the grant does not lock out the agents of an earlier release.
		// Plan 65 §6: device/debug-grant until the first debug grant of the generator version 3 (an older version can
		// not be required).
		if typ := map[string]string{DeviceFeatureCarrier: consent.TypeCarrier, DeviceFeatureLocked: consent.TypeLockedSettings,
			DeviceFeatureDebugGrant: consent.TypeDebugGrant, DeviceFeatureReporting: consent.TypeReporting}[f]; typ != "" {
			var n int
			if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents d WHERE d.network_id = ? AND d.type = ?
				AND (d.type <> ? OR EXISTS (SELECT 1 FROM document_versions v WHERE v.document_id = d.id AND v.generator >= 3))`,
				net.id, typ, consent.TypeDebugGrant).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				continue
			}
		}
		switch st.phase {
		case "waiting":
			with := reports[f]
			// 0 active devices: no device can lose a format; the notice starts.
			if active > 0 && 100*with < quota*active {
				if err := st.save(ctx, a.tx); err != nil {
					return err
				}
				continue
			}
			st.phase, st.noticeMs, st.deadlineMs = "notice", now, now+grace
		case "notice":
			if now < st.deadlineMs {
				continue
			}
			st.phase, st.enabledMs = "enabled", now
		}
		if err := st.save(ctx, a.tx); err != nil {
			return err
		}
	}
	return nil
}

// deviceReportsFeature reports whether the last posture report of the device has the device feature f.
func deviceReportsFeature(ctx context.Context, q querier, deviceID, f string) (bool, error) {
	var fs string
	err := q.QueryRowContext(ctx, `SELECT features FROM device_postures WHERE device_id = ?`, deviceID).Scan(&fs)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return slices.Contains(strings.Split(fs, "\n"), f), err
}

// notProxySQL excludes the devices of the proxies of Kubernetes publications (d: the devices) after the gate
// k8s/identity (plan 66 §4): a proxy reports its status, but it has no agent of its own and no device feature. A node
// before the gate does not record its report (Server.postureAccepted). The argument is FeatureK8sIdentity.
const notProxySQL = `NOT (EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)
	AND d.id IN (SELECT device_id FROM k8s_proxies WHERE device_id IS NOT NULL))`

// deviceFeatureReports counts the active devices with a posture report since now minus DeviceFeatureWindow, and,
// for each feature, those of them that report it.
func deviceFeatureReports(ctx context.Context, q querier, networkID string, now int64) (map[string]int, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.features FROM devices d JOIN device_postures p ON p.device_id = d.id
		WHERE d.network_id = ? AND d.state = 'active' AND p.reported_ms >= ? AND `+notProxySQL, networkID,
		now-DeviceFeatureWindow.Milliseconds(), FeatureK8sIdentity)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	counts := map[string]int{}
	active := 0
	for rows.Next() {
		var fs string
		if err := rows.Scan(&fs); err != nil {
			return nil, 0, err
		}
		active++
		for _, f := range strings.Split(fs, "\n") {
			if f != "" {
				counts[f]++
			}
		}
	}
	return counts, active, rows.Err()
}

// deviceFeature is a row of device_features.
type deviceFeature struct {
	networkID, name, phase          string
	held                            bool
	noticeMs, deadlineMs, enabledMs int64
	stored                          bool
}

func loadDeviceFeature(ctx context.Context, q querier, networkID, name string) (*deviceFeature, error) {
	st := &deviceFeature{networkID: networkID, name: name, phase: "waiting", stored: true}
	err := q.QueryRowContext(ctx, `SELECT phase, held, notice_ms, deadline_ms, enabled_ms FROM device_features
		WHERE network_id = ? AND feature = ?`, networkID, name).Scan(&st.phase, &st.held, &st.noticeMs, &st.deadlineMs,
		&st.enabledMs)
	if errors.Is(err, sql.ErrNoRows) {
		st.stored = false
		return st, nil
	}
	return st, err
}

func (st *deviceFeature) save(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO device_features (network_id, feature, phase, held, notice_ms, deadline_ms,
		enabled_ms) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (network_id, feature) DO UPDATE SET phase = excluded.phase,
		held = excluded.held, notice_ms = excluded.notice_ms, deadline_ms = excluded.deadline_ms,
		enabled_ms = excluded.enabled_ms`, st.networkID, st.name, st.phase, st.held, st.noticeMs, st.deadlineMs, st.enabledMs)
	return err
}

// setDeviceFeatureSettings sets the quota and the grace period (operation 50, high).
func (c *changeSet) setDeviceFeatureSettings(ctx context.Context, o *raftv1.SetDeviceFeatureSettings) error {
	if err := c.require(rolesAdmin, "SetDeviceFeatureSettings"); err != nil {
		return err
	}
	if q := o.GetQuotaPercent(); q < 50 || q > 100 {
		return reject("SetDeviceFeatureSettings: the quota %d %% (50 to 100)", q)
	}
	if o.GetGraceMs() < MinDeviceFeatureGrace.Milliseconds() || o.GetGraceMs() > 365*24*time.Hour.Milliseconds() {
		return reject("SetDeviceFeatureSettings: the grace period %s (%s to 8760h)", time.Duration(o.GetGraceMs())*time.Millisecond,
			MinDeviceFeatureGrace)
	}
	return c.exec(ctx, `UPDATE networks SET device_feature_quota = ?, device_feature_grace_ms = ? WHERE id = ?`,
		o.GetQuotaPercent(), o.GetGraceMs(), c.net.id)
}

// knownDeviceFeature checks a device feature of an operation: this binary knows it, and the node gate has it.
func (c *changeSet) knownDeviceFeature(ctx context.Context, op, f string) error {
	if !isDeviceFeature(f) {
		return reject("%s: %q is not a device feature", op, f)
	}
	lack, err := featureLack(ctx, c.apply, f)
	if err != nil {
		return err
	}
	if len(lack) > 0 {
		return reject("%s: the server nodes %s do not have %s yet", op, strings.Join(lack, ", "), f)
	}
	return nil
}

// holdDeviceFeature holds a device feature in its phase, or releases it (operation 51, high).
func (c *changeSet) holdDeviceFeature(ctx context.Context, o *raftv1.HoldDeviceFeature) error {
	if err := c.require(rolesAdmin, "HoldDeviceFeature"); err != nil {
		return err
	}
	if err := c.knownDeviceFeature(ctx, "HoldDeviceFeature", o.GetFeature()); err != nil {
		return err
	}
	st, err := loadDeviceFeature(ctx, c.tx, c.net.id, o.GetFeature())
	if err != nil {
		return err
	}
	if st.phase == "enabled" {
		return reject("HoldDeviceFeature: %s is enabled (a ratchet)", o.GetFeature())
	}
	st.held = o.GetHold()
	return st.save(ctx, c.tx)
}

// enableDeviceFeature enables a device feature at once (operation 52, critical): without the quota and the grace
// period. The devices without it drop out at their next renewal.
func (c *changeSet) enableDeviceFeature(ctx context.Context, o *raftv1.EnableDeviceFeature) error {
	if err := c.require(rolesAdmin, "EnableDeviceFeature"); err != nil {
		return err
	}
	if err := c.knownDeviceFeature(ctx, "EnableDeviceFeature", o.GetFeature()); err != nil {
		return err
	}
	st, err := loadDeviceFeature(ctx, c.tx, c.net.id, o.GetFeature())
	if err != nil {
		return err
	}
	if st.phase == "enabled" {
		return reject("EnableDeviceFeature: %s is enabled already", o.GetFeature())
	}
	st.phase, st.held, st.enabledMs = "enabled", false, c.now
	if st.noticeMs == 0 {
		st.noticeMs, st.deadlineMs = c.now, c.now
	}
	return st.save(ctx, c.tx)
}

// DeviceFeatureState is the state of a device feature for the server and the frontends.
type DeviceFeatureState struct {
	Name, Phase                     string
	Held                            bool
	With                            int // active devices that report it
	NoticeMs, DeadlineMs, EnabledMs int64
	Lacking                         []string // names of active devices without it, sorted (at most 50)
}

// DeviceFeatureStates returns the device features that this binary knows, with the counts at the time now (ms).
// The second result is the number of active devices that the quota counts.
func DeviceFeatureStates(ctx context.Context, q querier, now int64) ([]DeviceFeatureState, int, error) {
	var netID string
	if err := q.QueryRowContext(ctx, `SELECT id FROM networks`).Scan(&netID); err != nil {
		return nil, 0, err
	}
	counts, active, err := deviceFeatureReports(ctx, q, netID, now)
	if err != nil {
		return nil, 0, err
	}
	var out []DeviceFeatureState
	for _, f := range devfeature.Features {
		st, err := loadDeviceFeature(ctx, q, netID, f)
		if err != nil {
			return nil, 0, err
		}
		lacking, err := column(ctx, q, `SELECT d.name FROM devices d JOIN device_postures p ON p.device_id = d.id
			WHERE d.network_id = ? AND d.state = 'active' AND p.reported_ms >= ?
				AND instr(char(10) || p.features || char(10), char(10) || ? || char(10)) = 0 AND `+notProxySQL+`
			ORDER BY d.name LIMIT 50`, netID, now-DeviceFeatureWindow.Milliseconds(), f, FeatureK8sIdentity)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, DeviceFeatureState{Name: f, Phase: st.phase, Held: st.held, With: counts[f],
			NoticeMs: st.noticeMs, DeadlineMs: st.deadlineMs, EnabledMs: st.enabledMs, Lacking: lacking})
	}
	return out, active, nil
}

// ActiveDeviceFeatures returns the device features in the phases notice and enabled (for the configuration of the
// agents and the check at a renewal).
func ActiveDeviceFeatures(ctx context.Context, q querier) ([]*apiv1.DeviceFeature, error) {
	rows, err := q.QueryContext(ctx, `SELECT feature, phase, deadline_ms FROM device_features
		WHERE phase IN ('notice', 'enabled') ORDER BY feature`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.DeviceFeature
	for rows.Next() {
		f := &apiv1.DeviceFeature{}
		if err := rows.Scan(&f.Name, &f.Phase, &f.DeadlineMs); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeviceFeatureSettings returns the quota (percent), the grace period and the time of the last step.
func DeviceFeatureSettings(ctx context.Context, q querier) (quota int, grace time.Duration, stepMs int64, err error) {
	var graceMs int64
	err = q.QueryRowContext(ctx, `SELECT device_feature_quota, device_feature_grace_ms, device_feature_step_ms
		FROM networks`).Scan(&quota, &graceMs, &stepMs)
	return quota, time.Duration(graceMs) * time.Millisecond, stepMs, err
}

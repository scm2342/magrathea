package server

// The idle limit and the confirmation limit of devices on the node (release 0.28, plan 35, ADR-0059): the audit of a
// refused renewal, and the confirmation of a device by a login of its owner on it.

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"connectrpc.com/connect"

	"github.com/prometheus/client_golang/prometheus"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// confirmEvery: a login confirms its device at most once in this time (a command in the log for each login is
// not necessary). With a confirmation limit after the gate check/session-limit: at most 1/8 of the limit (plan 68
// §4.3).
const confirmEvery = time.Hour

// The results of a confirmation by a login (apiv1.DeviceConfirmation, plan 68 §4.3).
const (
	confirmConfirmed    = "confirmed"
	confirmNotNecessary = "not-necessary"
	confirmFailed       = "failed"
)

// checkIdle refuses an operational certificate to an active device that is idle or whose confirmation is due
// (ADR-0059). Each path that issues one calls it: Renew, GetEnrollmentStatus and RotateKeys (S-23, SR-2026-12-02: the
// other two paths gave the certificate of an idle device). It returns the limits for the answer of Renew.
func (s *Server) checkIdle(ctx context.Context, q statemodel.Querier, d *deviceInfo) (*statemodel.Idle, error) {
	idle, err := statemodel.DeviceIdle(ctx, q, d.id)
	if err != nil {
		return nil, err
	}
	if d.state == "active" {
		now := s.cfg.Now()
		why := idle.Refusal(now)
		// Plan 68 §4.2 (SEC-10): no operational certificate in the last minutes of the network access.
		if end := idle.AccessEndMs(); why == "" && end > 0 && time.UnixMilli(end).Sub(now) < accessMargin {
			why = fmt.Sprintf("access-ending: the network access of this device ends at %s; the owner must log in on "+
				"this device", time.UnixMilli(end).UTC().Format("2006-01-02 15:04 UTC"))
			if !idle.UserDevice {
				why = fmt.Sprintf("access-ending: the confirmation of this device is due at %s; an admin must confirm "+
					"it (magrathea admin device confirm-idle)", time.UnixMilli(end).UTC().Format("2006-01-02 15:04 UTC"))
			}
		}
		if why != "" {
			s.idleRefused(ctx, d.id, why, idle)
			return nil, idleError(why)
		}
	}
	return idle, nil
}

// idleSeenMark is the entry of a device in idleSeen: the time of the event, and the end of the network access of a
// user device with a short limit (0: none).
type idleSeenMark struct {
	at  time.Time
	end int64
}

// idleRefused writes a refused renewal into the audit log, once a day for each device; for a user device with a short
// limit once for each network access (S-565: the end of a short network access is a normal event each day).
func (s *Server) idleRefused(ctx context.Context, deviceID, why string, idle *statemodel.Idle) {
	now := s.cfg.Now()
	var end int64
	if idle.Short() {
		end = idle.AccessEndMs()
	}
	if v, ok := s.idleSeen.Load(deviceID); ok {
		last := v.(idleSeenMark)
		if (end > 0 && last.end == end) || (end == 0 && now.Sub(last.at) < 24*time.Hour) {
			return
		}
	}
	s.idleSeen.Store(deviceID, idleSeenMark{at: now, end: end})
	s.log.Info("renewal refused", "device", deviceID, "reason", why)
	s.audit(ctx, deviceID, auditDeviceIdle, deviceID, map[string]any{"reason": why})
}

// confirmLogin records that the owner of the device logged in on it (command 49): the idle time and the confirmation
// time start again. Only after the gate (the limits started), only for the owner, at most once in confirmEvery (with
// a confirmation limit: at most 1/8 of it). fresh: the login is a fresh authentication (a password or a passkey, or an
// IdP login whose auth_time satisfies the parameters of the challenge, freshAuth). authMs is the auth_time of an IdP
// login (0: none): with a short limit, the network access starts there (question 599). An error does not stop the
// login: the next login tries again. The result goes into the login answer (plan 68 §4.3; nil: the device has no
// confirmation limit, or the limits did not start).
func (s *Server) confirmLogin(ctx context.Context, userID, deviceID string, authMs int64,
	fresh bool) *apiv1.DeviceConfirmation {
	idle, err := statemodel.DeviceIdle(ctx, s.cfg.State, deviceID)
	if err != nil || idle == nil || !idle.Started {
		return nil
	}
	var owner sql.NullString
	var confirmed, first int64
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT owner_user_id, confirmed_ms, login_confirmed_ms, state
		FROM devices WHERE id = ?`, deviceID).Scan(&owner, &confirmed, &first, &state); err != nil || state != "active" {
		return nil
	}
	result := func(r, reason string, due int64) *apiv1.DeviceConfirmation {
		s.metrics.confirmations.WithLabelValues(r, reason).Inc()
		if idle.Confirm <= 0 {
			return nil
		}
		return &apiv1.DeviceConfirmation{Result: r, Reason: reason, ConfirmDueMs: due,
			ConfirmLimitMs: idle.Confirm.Milliseconds()}
	}
	if !owner.Valid || owner.String != userID {
		return result(confirmFailed, "not-owner", idle.ConfirmDueMs)
	}
	// Plan 68 §4.3 (question 600): with a short limit, an IdP login confirms only with a fresh authentication.
	if idle.Session && idle.Short() && !fresh {
		return result(confirmFailed, "auth-time", idle.ConfirmDueMs)
	}
	// S-546 (plan 68 §4.3): the network access starts at auth_time only with a short limit, where the node asked for
	// a fresh authentication. A longer limit confirms at the time of the login, as before.
	if !idle.Session || !idle.Short() {
		authMs = 0
	}
	now := s.cfg.Now()
	every := confirmEvery
	if idle.Session && idle.Confirm > 0 {
		every = min(confirmEvery, idle.Confirm/8)
	}
	// The first login on the device always confirms it (question 605: devices.login_confirmed_ms).
	if now.Sub(time.UnixMilli(confirmed)) < every && (first > 0 || !idle.Session) {
		return result(confirmNotNecessary, "", idle.ConfirmDueMs)
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN, &raftv1.ConfirmDeviceLogin{
		DeviceId: deviceID, UserId: userID, TimeMs: s.nextConfirmMs(now), AuthMs: authMs}); err != nil {
		s.log.Warn("the confirmation of the device by the login", "device", deviceID, "error", err)
		reason := "refused"
		if connect.CodeOf(err) == connect.CodeUnavailable { // question 601: no local queue for a confirmation
			reason = "no-quorum"
		}
		return result(confirmFailed, reason, idle.ConfirmDueMs)
	}
	s.idleSeen.Delete(deviceID)
	s.audit(ctx, userID, auditDeviceConfirmed, deviceID, map[string]any{"by": "login"})
	due := idle.ConfirmDueMs
	if after, err := statemodel.DeviceIdle(ctx, s.cfg.State, deviceID); err == nil && after != nil {
		due = after.ConfirmDueMs
	}
	return result(confirmConfirmed, "", due)
}

// nextConfirmMs is the time of a new confirmation command: now, but at least 1 ms after the last one of this node.
// Two logins in the same millisecond give two different entries; else the state machine refuses the second one as a
// replay of the first (seen on FreeBSD). The 1 ms is far inside the tolerance of the time.
func (s *Server) nextConfirmMs(now time.Time) int64 {
	for {
		last := s.confirmMs.Load()
		ms := max(now.UnixMilli(), last+1)
		if s.confirmMs.CompareAndSwap(last, ms) {
			return ms
		}
	}
}

// deviceIdle fills the limits of a device in the admin list (release 0.28).
func (s *Server) deviceIdle(ctx context.Context, dev *apiv1.Device) error {
	d, err := statemodel.DeviceIdle(ctx, s.cfg.State, dev.GetId())
	if err != nil || d == nil {
		return err
	}
	dev.IdleLimitMs, dev.IdleLayer = d.Idle.Milliseconds(), d.IdleLayer
	dev.ConfirmLimitMs, dev.ConfirmLayer = d.Confirm.Milliseconds(), d.ConfirmLayer
	dev.IdleAtMs, dev.ConfirmDueMs = d.IdleAtMs, d.ConfirmDueMs
	if dev.GetState() == apiv1.DeviceState_DEVICE_STATE_ACTIVE {
		dev.IdleReason = d.Refusal(s.cfg.Now())
	}
	var idle, confirm sql.NullInt64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT idle_ms, confirm_ms FROM devices WHERE id = ?`, dev.GetId()).
		Scan(&idle, &confirm); err != nil {
		return err
	}
	dev.OwnIdleMs, dev.OwnConfirmMs = -1, -1
	if idle.Valid {
		dev.OwnIdleMs = idle.Int64
	}
	if confirm.Valid {
		dev.OwnConfirmMs = confirm.Int64
	}
	return nil
}

// collectIdle is the metric magrathea_device_idle (release 0.28, plan 35): the active devices whose renewal the node
// refuses now, by kind; an alert for the idle service devices.
func (s *Server) collectIdle(ctx context.Context, ch chan<- prometheus.Metric) {
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE state = 'active'`)
	if err != nil {
		return
	}
	n := map[string]float64{"user": 0, "service": 0, "access-ended": 0}
	now := s.cfg.Now()
	for _, id := range ids {
		d, err := statemodel.DeviceIdle(ctx, s.cfg.State, id)
		if err != nil || d.Refusal(now) == "" {
			continue
		}
		switch {
		case d.UserDevice && d.Confirm > 0 && d.Confirm <= statemodel.ShortLimit &&
			!(d.IdleAtMs > 0 && now.UnixMilli() >= d.IdleAtMs):
			// Plan 68 §5 (CON-16, SEC-09): the normal end of a short network access, not an idle device.
			n["access-ended"]++
		case d.UserDevice:
			n["user"]++
		default:
			n["service"]++
		}
	}
	for kind, v := range n {
		ch <- prometheus.MustNewConstMetric(idleDesc, prometheus.GaugeValue, v, kind)
	}
}

package fsm

// The reports of a service device (release 0.53, plan 65 §3.5, question 566): an owner requests them with a change
// set; the agent sends them only after the local consent of the admin of the host (`magrathea reports service on` as
// root), as the debug session of a service device (S-37). The consent stays on the host: the state has the request,
// and the server nodes take the reports of the current version of the grant.

import (
	"context"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

func (c *changeSet) setServiceReporting(ctx context.Context, o *raftv1.SetServiceReporting) error {
	const op = "SetServiceReporting"
	if err := c.require([]string{"owner"}, op); err != nil {
		return err
	}
	var user sql.NullString
	var state string
	var unmanaged int
	err := c.tx.QueryRowContext(ctx, `SELECT d.owner_user_id, d.state,
		EXISTS (SELECT 1 FROM unmanaged_devices u WHERE u.device_id = d.id) FROM devices d
		WHERE d.id = ? AND d.network_id = ?`, o.GetDeviceId(), c.net.id).Scan(&user, &state, &unmanaged)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("%s: no device %s", op, o.GetDeviceId())
	} else if err != nil {
		return err
	}
	switch {
	case user.Valid:
		return reject("%s: %s is a device of a user: its user accepts the reporting grant", op, o.GetDeviceId())
	case unmanaged != 0:
		return reject("%s: %s is an unmanaged device (no agent)", op, o.GetDeviceId())
	case state == "revoked":
		return reject("%s: %s is revoked", op, o.GetDeviceId())
	}
	if !o.GetOn() {
		_, err := c.tx.ExecContext(ctx, `UPDATE devices SET service_reporting_ms = NULL WHERE id = ?`, o.GetDeviceId())
		return err
	}
	if on, err := gateOpen(ctx, c.apply, featureReporting); err != nil {
		return err
	} else if !on {
		return reject("%s: the reports need release 0.53 on all server nodes", op)
	}
	g, err := liveGrantType(ctx, c.tx, c.net.id, consent.TypeReporting, "", o.GetDeviceId())
	if err != nil {
		return err
	}
	if g == nil {
		return reject("%s: no reporting grant applies to the device %s (its target)", op, o.GetDeviceId())
	}
	_, err = c.tx.ExecContext(ctx, `UPDATE devices SET service_reporting_ms = coalesce(service_reporting_ms, ?)
		WHERE id = ?`, c.now, o.GetDeviceId())
	return err
}

// serviceReporting is deviceReporting for a service device: the current version of the grant while an owner
// requests the reports (the agent sends only with the local consent of the host).
func serviceReporting(ctx context.Context, q querier, out *ReportingAcceptance, deviceID string, now int64) (*ReportingAcceptance, error) {
	var since sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT service_reporting_ms FROM devices WHERE id = ?`, deviceID).Scan(&since); err != nil {
		return nil, err
	}
	if !since.Valid {
		return nil, nil
	}
	g, err := liveGrantType(ctx, q, out.NetworkID, consent.TypeReporting, "", deviceID)
	if err != nil || g == nil {
		return nil, err
	}
	if e := g.reporting.GetEndMs(); e > 0 && e <= now {
		return nil, nil
	}
	out.DocumentID, out.Current, out.Limits = g.id, g.reporting, g.reporting
	out.Version, out.Hash, out.AcceptedMs = g.version, g.hash, since.Int64
	return out, nil
}

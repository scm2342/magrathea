package statemodel

import (
	"cmp"
	"context"
	"database/sql"
	"slices"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// The causes of a restriction for the display (plan 79 §4.10): Restriction.cause.
const (
	CauseConsent    = "consent"    // a document waits (devices.consent_restricted_ms)
	CauseGatekeeper = "gatekeeper" // a verdict restrict (device_restrictions, cause verdict)
	CauseMissing    = "missing"    // no current verdict ok in the mode required (a row, or a new device)
	CauseNotice     = "notice"     // the mode required needs a new verdict ok before the deadline
)

// Restrictions returns the causes of the restriction of each device of the network and the notices of the mode
// required (plan 79 §4.10), by device ID: consent first, then by the name of the gatekeeper. Before the gate
// gatekeeper/verdicts: nil (the bundles and the device lists stay as before the gate). It reads only values of the
// state (the time of the notices is networks.consent_step_ms, the time of the last step), so each node gives the same
// list, and the configuration agreement covers it.
//
// The list follows the view restricted_devices: a row of device_restrictions counts only in the scope of its
// gatekeeper, and an exemption sets exempt (the cause has no effect). A held verdict (the brake) and a verdict of a
// paused gatekeeper are not causes, so they are not in the list.
func Restrictions(ctx context.Context, q Querier, networkID string) (map[string][]*apiv1.Restriction, error) {
	if gate, err := gatekeeperGate(ctx, q); err != nil || !gate {
		return nil, err
	}
	out := map[string][]*apiv1.Restriction{}
	exempt := map[string]bool{}
	ids, err := list(ctx, q, `SELECT x.device_id FROM device_exempt x JOIN devices d ON d.id = x.device_id
		WHERE d.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		exempt[id] = true
	}
	// The consent cause (the column) and the rows of the gatekeepers in their scope.
	rows, err := q.QueryContext(ctx, `SELECT id, '', ?2, consent_restricted_ms, 0, '', '', '', 0 FROM devices
			WHERE network_id = ?1 AND consent_restricted_ms IS NOT NULL
		UNION ALL SELECT r.device_id, g.name, CASE r.cause WHEN 'verdict' THEN ?3 ELSE ?4 END, r.since_ms, r.end_ms,
				r.reason, r.text, g.help, 0
			FROM device_restrictions r JOIN gatekeeper_scope s ON s.gatekeeper_id = r.gatekeeper_id AND s.device_id = r.device_id
			JOIN gatekeepers g ON g.id = r.gatekeeper_id WHERE g.network_id = ?1
		UNION ALL SELECT s.device_id, g.name, ?4, 0, 0, '', '', g.help, 0
			FROM gatekeeper_scope s JOIN gatekeepers g ON g.id = s.gatekeeper_id
			WHERE g.network_id = ?1 AND g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_verdicts v WHERE v.gatekeeper_id = g.id AND v.device_id = s.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_join_grace j WHERE j.gatekeeper_id = g.id AND j.device_id = s.device_id)
		UNION ALL SELECT v.device_id, g.name, ?5, 0, 0, '', '', g.help, v.time_ms + g.fresh_ms + g.grace_ms
			FROM gatekeeper_verdicts v JOIN gatekeeper_scope s ON s.gatekeeper_id = v.gatekeeper_id AND s.device_id = v.device_id
			JOIN gatekeepers g ON g.id = v.gatekeeper_id JOIN networks n ON n.id = g.network_id
			WHERE g.network_id = ?1 AND g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND v.state IN ('ok', 'pending') AND v.time_ms + g.fresh_ms <= n.consent_step_ms
				AND NOT EXISTS (SELECT 1 FROM device_restrictions x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_held x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id)`,
		networkID, CauseConsent, CauseGatekeeper, CauseMissing, CauseNotice)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var dev string
		var since sql.NullInt64
		r := &apiv1.Restriction{}
		if err := rows.Scan(&dev, &r.Gatekeeper, &r.Cause, &since, &r.EndMs, &r.Reason, &r.Text, &r.Help,
			&r.DeadlineMs); err != nil {
			return nil, err
		}
		r.SinceMs = since.Int64
		r.Exempt = exempt[dev] && r.Cause != CauseConsent // an exemption holds only the causes of the gatekeepers
		out[dev] = append(out[dev], r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b *apiv1.Restriction) int {
			return cmp.Or(cmp.Compare(a.GetGatekeeper(), b.GetGatekeeper()), cmp.Compare(a.GetCause(), b.GetCause()))
		})
	}
	return out, nil
}

// Restricted reports whether the list has a cause with an effect (not a notice, not exempt).
func Restricted(list []*apiv1.Restriction) bool {
	return slices.ContainsFunc(list, func(r *apiv1.Restriction) bool {
		return r.GetCause() != CauseNotice && !r.GetExempt()
	})
}

package fsm

import (
	"context"
	"slices"
	"strings"
)

// The names of a service that waits for an approval (S-442, SR-2026-12-19; plan 61 §4.3): with the gate
// check/fixes-0.52, a new name directly in the zone of a waiting service stays in the request (services.pending_names)
// and is not reserved. Thus a host can not hold the names of new logins, devices or records with requests that nobody
// approves. The request checks that each name is free now; the approval checks it again and reserves it.

// waitingService reports whether the service waits for an approval and the gate check/fixes-0.52 is open.
func (c *changeSet) waitingService(ctx context.Context, id string) (bool, error) {
	if on, err := gateOpen(ctx, c.apply, featureFixes052); err != nil || !on {
		return false, err
	}
	return c.exists(ctx, `SELECT 1 FROM services WHERE id = ? AND state = 'pending'`, id)
}

// setPendingGroupsNames sets the groups and the names of a waiting service: a name that the service had already
// (reserved before, for example of a stopped service) stays reserved; each other name must be free now and waits.
func (c *changeSet) setPendingGroupsNames(ctx context.Context, op, id string, groups, names, had []string) error {
	var keep, wait []string
	for _, n := range names {
		if slices.Contains(had, n) {
			keep = append(keep, n)
		} else {
			wait = append(wait, n)
		}
	}
	if err := c.setServiceGroupsNames(ctx, op, id, groups, keep); err != nil {
		return err
	}
	for _, n := range wait {
		if err := c.serviceZoneNameFree(ctx, op, n, id); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE services SET pending_names = ? WHERE id = ?`, strings.Join(wait, "\n"), id)
}

// serviceRequestedNames returns the names directly in the zone of a service, sorted (the reserved names and the names
// that wait), and the names that wait.
func serviceRequestedNames(ctx context.Context, q querier, id string) (all, waiting []string, err error) {
	if all, err = column(ctx, q, `SELECT name FROM service_names WHERE service_id = ?`, id); err != nil {
		return nil, nil, err
	}
	var pending string
	if err := q.QueryRowContext(ctx, `SELECT pending_names FROM services WHERE id = ?`, id).Scan(&pending); err != nil {
		return nil, nil, err
	}
	waiting = splitLines(pending)
	all = append(all, waiting...)
	slices.Sort(all)
	return all, waiting, nil
}

// reservePendingNames reserves the names that waited, at the approval: each one must be free now.
func (c *changeSet) reservePendingNames(ctx context.Context, op, id string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	for _, n := range names {
		if err := c.serviceZoneNameFree(ctx, op, n, id); err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO service_names VALUES (?, ?, ?)`, c.net.id, n, id); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE services SET pending_names = '' WHERE id = ?`, id)
}

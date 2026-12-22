package fsm

import "context"

// endHostServices ends the identities of the services of a revoked host (S-443, SR-2026-12-19; plan 61 §3, §5): a
// service that the host published is removed with its names; the host leaves each service of an admin. The address of
// each identity is held until the end of its last certificate, as after a removal. Without this, the names
// <service>.<host> and the names directly in the zone, and the addresses, stay for ever, and a new device with the
// name of the host can not publish its services again. Only with the gate check/fixes-0.52.
func (c *changeSet) endHostServices(ctx context.Context, device string) error {
	if on, err := gateOpen(ctx, c.apply, featureFixes052); err != nil || !on {
		return err
	}
	own, err := column(ctx, c.tx, `SELECT DISTINCT s.id FROM services s JOIN service_identities i ON i.service_id = s.id
		WHERE i.device_id = ? AND i.removed_ms IS NULL AND s.source = 'device' AND s.state <> 'removed' ORDER BY s.id`,
		device)
	if err != nil {
		return err
	}
	for _, id := range own {
		if err := c.endService(ctx, id); err != nil {
			return err
		}
	}
	return c.endServiceIdentities(ctx, `device_id = ?`, device)
}

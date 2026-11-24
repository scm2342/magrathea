// Package statemodel reads the compiler model (plans/17) from the replicated state: the hosts with their
// certificate names and groups, and the policy. The server (the configurations), the FSM (the effects of a change
// set, plans/19) and the preview use this one implementation, so that the effects that an approver signs are the
// effects that the FSM calculates.
package statemodel

import (
	"context"
	"database/sql"

	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
)

// CanonicalAPIPort is the API port of the model for the effects (plans/19): the port is a setting of each node,
// not part of the replicated state; the FSM and the preview use this value, so that the effects hash is the same.
const CanonicalAPIPort = 4242

// Querier is *sql.DB or *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func list(ctx context.Context, q Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Groups returns the groups of the operational certificate of a device (plans/02): the groups of its profile, of
// the device, and of its owner, with the reserved groups (pki.OperationalGroups).
func Groups(ctx context.Context, q Querier, deviceID, profileID, ownerUserID, ownerLogin string) ([]string, error) {
	profileGroups, err := list(ctx, q, `SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.profile_id = ? AND g.deleted_ms IS NULL`, profileID)
	if err != nil {
		return nil, err
	}
	deviceGroups, err := list(ctx, q, `SELECT g.name FROM device_groups dg JOIN groups g ON g.id = dg.group_id
		WHERE dg.device_id = ? AND g.deleted_ms IS NULL`, deviceID)
	if err != nil {
		return nil, err
	}
	ownerGroups, err := list(ctx, q, `SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id
		WHERE ug.user_id = ? AND g.deleted_ms IS NULL`, ownerUserID)
	if err != nil {
		return nil, err
	}
	return pki.OperationalGroups(profileGroups, deviceGroups, ownerGroups, ownerLogin)
}

// CertName is the name of the operational certificate (plans/02, plans/10): <device>.<login>.<zone> for a device of
// a user, <device>.<zone> for a service device.
func CertName(device, ownerLogin, zone string) string {
	if ownerLogin != "" {
		return device + "." + ownerLogin + "." + zone
	}
	return device + "." + zone
}

// Model returns the compiler model of the network: the active server nodes and all devices that are not revoked,
// sorted by ID.
func Model(ctx context.Context, q Querier, networkID, zone string, apiPort uint16) (*policy.Model, error) {
	model := &policy.Model{APIPort: apiPort}
	nodes, err := list(ctx, q, `SELECT id FROM nodes WHERE network_id = ? AND state = 'active' ORDER BY id`, networkID)
	if err != nil {
		return nil, err
	}
	for _, id := range nodes {
		model.Hosts = append(model.Hosts, policy.Host{ID: id, CertName: id, Groups: []string{policy.GroupMember},
			Operational: true, Server: true})
	}
	type device struct {
		id, name, state, user, profile, login string
		strict                                bool
	}
	rows, err := q.QueryContext(ctx, `SELECT d.id, d.name, d.state, coalesce(d.owner_user_id, ''),
			coalesce(d.owner_profile_id, ''), coalesce(u.login, ''), coalesce(p.strict_outbound, 0)
		FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.network_id = ? AND d.state <> 'revoked' ORDER BY d.id`, networkID)
	if err != nil {
		return nil, err
	}
	var devices []device
	for rows.Next() {
		var d device
		if err := rows.Scan(&d.id, &d.name, &d.state, &d.user, &d.profile, &d.login, &d.strict); err != nil {
			rows.Close()
			return nil, err
		}
		devices = append(devices, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range devices {
		h := policy.Host{ID: d.id, Device: d.name, StrictOutbound: d.strict, Operational: d.state == "active"}
		if h.Operational {
			h.CertName = CertName(d.name, d.login, zone)
			if h.Groups, err = Groups(ctx, q, d.id, d.profile, d.user, d.login); err != nil {
				return nil, err
			}
		}
		model.Hosts = append(model.Hosts, h)
	}
	return model, nil
}

// Policy returns the text of the policy of the network.
func Policy(ctx context.Context, q Querier, networkID string) (string, error) {
	var text string
	err := q.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, networkID).Scan(&text)
	return text, err
}

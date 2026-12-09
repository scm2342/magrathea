package statemodel

// The grants with a version for each device (release 0.40, plan 47 §6.2, §6.3, question 423): the roles of a device
// of a user that carries the traffic of others (the carrier grant), and the locks of its settings. When the network
// requires a grant, the compiler offers only the accepted roles, and a lock applies only when the device accepted
// it. The content of each acceptance is in consent_records.content.

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/settings"
)

// Grants is the state of the device grants of a network.
type Grants struct {
	CarrierRequired, LockedRequired bool
	CarrierDoc, LockedDoc           string // the document IDs ("": none)
	userDevices                     map[string]bool
	carrier                         map[string]*signv1.Carrier
	locked                          map[string]*signv1.LockedSettings
}

// GrantDocument returns the live document of a device grant type: its ID and whether it is required ("": none).
func GrantDocument(ctx context.Context, q Querier, networkID, typ string) (string, bool, error) {
	var id string
	var required bool
	err := q.QueryRowContext(ctx, `SELECT id, required FROM documents WHERE network_id = ? AND kind = 'grant' AND type = ?
		AND retired_ms IS NULL ORDER BY id LIMIT 1`, networkID, typ).Scan(&id, &required)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return id, required, err
}

// LoadGrants reads the device grants of the network.
func LoadGrants(ctx context.Context, q Querier, networkID string) (*Grants, error) {
	g := &Grants{userDevices: map[string]bool{}, carrier: map[string]*signv1.Carrier{},
		locked: map[string]*signv1.LockedSettings{}}
	var err error
	if g.CarrierDoc, g.CarrierRequired, err = GrantDocument(ctx, q, networkID, consent.TypeCarrier); err != nil {
		return nil, err
	}
	if g.LockedDoc, g.LockedRequired, err = GrantDocument(ctx, q, networkID, consent.TypeLockedSettings); err != nil {
		return nil, err
	}
	if !g.CarrierRequired && !g.LockedRequired {
		return g, nil
	}
	devs, err := list(ctx, q, `SELECT id FROM devices WHERE network_id = ? AND owner_user_id IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM unmanaged_devices u WHERE u.device_id = devices.id)`, networkID)
	if err != nil {
		return nil, err
	}
	for _, d := range devs {
		g.userDevices[d] = true
	}
	for _, doc := range []string{g.CarrierDoc, g.LockedDoc} {
		if doc == "" {
			continue
		}
		contents, err := acceptedContents(ctx, q, doc)
		if err != nil {
			return nil, err
		}
		for dev, raw := range contents {
			if doc == g.CarrierDoc {
				c := &signv1.Carrier{}
				if err := proto.Unmarshal(raw, c); err != nil {
					return nil, err
				}
				g.carrier[dev] = c
			} else {
				l := &signv1.LockedSettings{}
				if err := proto.Unmarshal(raw, l); err != nil {
					return nil, err
				}
				g.locked[dev] = l
			}
		}
	}
	return g, nil
}

// acceptedContents returns the content of the last record of each device for the document, when it is an acceptance
// (a withdrawal ends it). The grants with a version for each device have no end of the acceptance.
func acceptedContents(ctx context.Context, q Querier, docID string) (map[string][]byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.device_id, r.action, r.content FROM consent_records r
		WHERE r.document_id = ? AND r.accepter = 'device' AND r.id = (SELECT max(x.id) FROM consent_records x
			WHERE x.document_id = r.document_id AND x.device_id = r.device_id)`, docID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var dev, action string
		var content []byte
		if err := rows.Scan(&dev, &action, &content); err != nil {
			return nil, err
		}
		if action == "accept" && content != nil {
			out[dev] = content
		}
	}
	return out, rows.Err()
}

// AcceptedContent returns the accepted content of a device for the document (nil: none).
func AcceptedContent(ctx context.Context, q Querier, docID, deviceID string) ([]byte, error) {
	var action string
	var content []byte
	err := q.QueryRowContext(ctx, `SELECT action, content FROM consent_records WHERE document_id = ? AND device_id = ?
		AND accepter = 'device' ORDER BY id DESC LIMIT 1`, docID, deviceID).Scan(&action, &content)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && action != "accept") {
		return nil, nil
	}
	return content, err
}

// Applies reports whether the grants apply to the host: a managed device of a user, when the network requires a grant
// (the flags of its bundle; a service device, a server node and an unmanaged client need no grant).
func (g *Grants) Applies(hostID string) (carrier, locked bool) {
	if g == nil || !g.userDevices[hostID] {
		return false, false
	}
	return g.CarrierRequired, g.LockedRequired
}

// CarrierAllows reports whether the compiler offers the exit node of the host: always for a host that is not a
// managed device of a user, and when the network does not require the carrier grant.
func (g *Grants) CarrierAllows(hostID, exitNode string) bool {
	if g == nil || !g.CarrierRequired || !g.userDevices[hostID] {
		return true
	}
	return consent.CarrierHas(g.carrier[hostID], exitNode)
}

// CarrierAllowsRoute reports whether the compiler offers the route with these networks of the host (S-224: the
// accepted content has the name and the networks).
func (g *Grants) CarrierAllowsRoute(hostID, route string, cidrs []string) bool {
	if g == nil || !g.CarrierRequired || !g.userDevices[hostID] {
		return true
	}
	return consent.CarrierHasRoute(g.carrier[hostID], route, cidrs)
}

// LockApplies reports whether a lock of the setting with the value applies to the device with the rule locked.
func (g *Grants) LockApplies(deviceID, key, value string) bool {
	if g == nil || !g.LockedRequired || !g.userDevices[deviceID] {
		return true
	}
	return consent.LockHas(g.locked[deviceID], key, value)
}

// DeviceCarrier returns the roles of a device as a carrier: the names of its routes and exit nodes.
func DeviceCarrier(ctx context.Context, q Querier, deviceID string) (*signv1.Carrier, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.name, r.cidrs FROM routes r JOIN route_gateways g ON g.route_id = r.id
		WHERE g.device_id = ? ORDER BY r.name`, deviceID)
	if err != nil {
		return nil, err
	}
	var routes []string
	networks := map[string]string{}
	for rows.Next() {
		var name, cidrs string
		if err := rows.Scan(&name, &cidrs); err != nil {
			rows.Close()
			return nil, err
		}
		routes = append(routes, name)
		networks[name] = consent.Networks(strings.Split(cidrs, "\n"))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	exits, err := list(ctx, q, `SELECT name FROM exit_nodes WHERE device_id = ? ORDER BY name`, deviceID)
	if err != nil {
		return nil, err
	}
	return consent.NormalizeCarrier(&signv1.Carrier{Routes: routes, ExitNodes: exits, Networks: networks}), nil
}

// DeviceLocks returns the locks that an admin set for a device: the settings with the rule locked from an entry (not
// the keys that are always locked), with their effective values. The groups are the groups without a restriction,
// so that a restriction does not change the locks.
func DeviceLocks(ctx context.Context, q Querier, networkID, deviceID string) (*signv1.LockedSettings, error) {
	var profile, owner, login sql.NullString
	err := q.QueryRowContext(ctx, `SELECT d.owner_profile_id, d.owner_user_id, u.login FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id WHERE d.id = ?`, deviceID).Scan(&profile, &owner, &login)
	if err != nil {
		return nil, err
	}
	groups, err := baseGroups(ctx, q, deviceID, profile.String, owner.String, login.String)
	if err != nil {
		return nil, err
	}
	src, err := LoadSettings(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	eff, _ := settings.Resolve(src.Entries(deviceID, profile.String, groups))
	out := &signv1.LockedSettings{}
	for _, d := range settings.Catalogue {
		if e := eff[d.Key]; !d.AdminOnly && e.Rule == settings.Locked {
			out.Settings = append(out.Settings, &signv1.LockedSetting{Key: d.Key, Value: e.Value})
		}
	}
	return consent.NormalizeLocked(out), nil
}

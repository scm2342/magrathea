package statemodel

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/scm2342/magrathea/internal/settings"
)

// SettingsSource is the state of the settings of a network: the entries of all layers, and the exit offers as
// entries of the profile/group layer (plans/24, question 106). Load it once; Entries selects the entries of one
// device.
type SettingsSource struct {
	network  []settings.Entry
	profiles map[string][]settings.Entry // by profile ID
	groups   map[string][]settings.Entry // by group name
	devices  map[string][]settings.Entry // by device ID
}

// LoadSettings reads the settings and the exit offers of the network.
func LoadSettings(ctx context.Context, q Querier, networkID string) (*SettingsSource, error) {
	s := &SettingsSource{profiles: map[string][]settings.Entry{}, groups: map[string][]settings.Entry{},
		devices: map[string][]settings.Entry{}}
	rows, err := q.QueryContext(ctx, `SELECT s.layer, s.target_id, coalesce(p.name, g.name, ''), s.key, s.value, s.rule, s.priority
		FROM settings s LEFT JOIN profiles p ON s.layer = 'profile' AND p.id = s.target_id
			LEFT JOIN groups g ON s.layer = 'group' AND g.id = s.target_id AND g.deleted_ms IS NULL
		WHERE s.network_id = ? ORDER BY s.layer, s.target_id, s.key`, networkID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e settings.Entry
		var id string
		if err := rows.Scan(&e.Layer, &id, &e.Target, &e.Key, &e.Value, &e.Rule, &e.Priority); err != nil {
			rows.Close()
			return nil, err
		}
		switch e.Layer {
		case settings.LayerNetwork:
			s.network = append(s.network, e)
		case settings.LayerProfile:
			s.profiles[id] = append(s.profiles[id], e)
		case settings.LayerGroup:
			if e.Target != "" { // a deleted group has no entries
				s.groups[e.Target] = append(s.groups[e.Target], e)
			}
		case settings.LayerDevice:
			e.Target = ""
			s.devices[id] = append(s.devices[id], e)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	names := map[string]string{}
	nrows, err := q.QueryContext(ctx, `SELECT id, name FROM exit_nodes WHERE network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var id, name string
		if err := nrows.Scan(&id, &name); err != nil {
			nrows.Close()
			return nil, err
		}
		names[id] = name
	}
	nrows.Close()
	orows, err := q.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(p.name, g.name, ''), o.mode, o.exit_node_ids,
			o.kill_switch, o.block_local_network, o.priority
		FROM exit_offers o LEFT JOIN profiles p ON o.target_kind = 'profile' AND p.id = o.target_id
			LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? ORDER BY o.target_kind, o.target_id`, networkID)
	if err != nil {
		return nil, err
	}
	defer orows.Close()
	for orows.Next() {
		var kind, id, name, mode, exits, kill string
		var block bool
		var prio int
		if err := orows.Scan(&kind, &id, &name, &mode, &exits, &kill, &block, &prio); err != nil {
			return nil, err
		}
		nodes := []string{}
		for _, x := range strings.Split(exits, "\n") {
			if n, ok := names[x]; ok {
				nodes = append(nodes, n)
			}
		}
		nj, _ := json.Marshal(nodes)
		local := "allow"
		if block {
			local = "block"
		}
		es := []settings.Entry{
			{Key: "exit.mode", Value: strconv.Quote(mode)},
			{Key: "exit.nodes", Value: string(nj)},
			{Key: "exit.kill_switch", Value: strconv.Quote(kill)},
			{Key: "exit.local_network", Value: strconv.Quote(local)},
		}
		for i := range es {
			es[i].Layer, es[i].Target, es[i].Priority = kind, name, prio
		}
		if kind == settings.LayerProfile {
			s.profiles[id] = append(s.profiles[id], es...)
		} else if name != "" {
			s.groups[name] = append(s.groups[name], es...)
		}
	}
	return s, orows.Err()
}

// Entries returns the entries of a device: the network, its profile, the groups of its certificate, the device.
func (s *SettingsSource) Entries(deviceID, profileID string, groups []string) []settings.Entry {
	out := slices.Clone(s.network)
	out = append(out, s.profiles[profileID]...)
	for _, g := range groups {
		out = append(out, s.groups[g]...)
	}
	return append(out, s.devices[deviceID]...)
}

// DeviceProfiles returns the profile ID of each device of a profile (by device ID).
func DeviceProfiles(ctx context.Context, q Querier, networkID string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, owner_profile_id FROM devices WHERE network_id = ? AND owner_profile_id IS NOT NULL`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, p string
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

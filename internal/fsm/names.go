package fsm

import (
	"context"
	"database/sql"
	"errors"
)

// featureLoginNames is the rule of question 520 (plan 61 §6, R-03): a login and the name of a device, a node or a
// WireGuard peer exclude each other, also a removed login. Names that are equal before the gate opens stay.
const featureLoginNames = "check/login-names"

// nameKind is the kind of a name of a host or of a user: the first label below the zone (a node, a device of a
// profile, a login) or below a login (a device of a user, a peer). All of them are in one name space: the names of
// devices are unique in the network (also of the devices of users), and so are the names of the peers.
type nameKind int

const (
	nameLogin nameKind = iota
	nameDevice
	nameNode
	namePeer
	// nameService is the first label of a name of a service directly in the zone (plan 61 §6): it must not be a host
	// or a login, independent of the gate of question 520 (the names of services are new).
	nameService
)

var nameKindText = map[nameKind]string{nameLogin: "login", nameDevice: "device name", nameNode: "node name",
	namePeer: "peer name", nameService: "zone name of a service"}

// hostNameFree is the one check "is this name free" for a login and the name of a device, a node or a WireGuard
// peer (plan 59 §4, plan 61 §6). self is the ID of the device or the peer that keeps its name (a rename), or empty.
// loginNames is the gate featureLoginNames. For a login, the caller checks the other logins. The other names of the zone (admin records, the names of Kubernetes
// Services, the cluster labels) have their own checks; each of them refuses the names of this function.
func hostNameFree(ctx context.Context, q querier, networkID string, kind nameKind, name, self string,
	loginNames bool) error {
	what := nameKindText[kind]
	if err := k8sLabelFree(ctx, q, networkID, what, name); err != nil {
		return err
	}
	type check struct {
		query, text string
		args        []any
	}
	device := check{`SELECT 1 FROM devices WHERE network_id = ? AND name = ? AND state <> 'revoked' AND id <> ?`,
		"in use by a device", []any{networkID, name, self}}
	node := check{qNameOfNode, "in use by a server node", []any{networkID, name}}
	peer := check{`SELECT 1 FROM wireguard_peers WHERE network_id = ? AND name = ? AND state <> 'ended' AND id <> ?`,
		"in use by a WireGuard peer", []any{networkID, name, self}}
	login := check{`SELECT 1 FROM users WHERE network_id = ?1 AND (login = ?2 OR removed_login = ?2)`,
		"the login of a user", []any{networkID, name}}
	var checks []check
	switch kind {
	case nameLogin: // the caller checks the other logins (an admin can give a removed login again)
		if loginNames {
			checks = append(checks, device, node, peer)
		}
		// S-431 (SR-2026-12-19): also without the gate, a login is not the name of a host of a service: the identity
		// <svc>.<host> would be the name of a device of the user.
		checks = append(checks, check{`SELECT 1 FROM service_identities i JOIN devices d ON d.id = i.device_id
			WHERE d.network_id = ? AND d.name = ? AND d.owner_user_id IS NULL AND i.removed_ms IS NULL`,
			"the name of a host of a service", []any{networkID, name}})
	case nameDevice, namePeer:
		checks = []check{device, node, peer}
		if loginNames {
			checks = append(checks, login)
		}
	case nameNode:
		checks = []check{node, device}
		if loginNames {
			checks = append(checks, peer, login)
		}
	case nameService:
		checks = []check{device, node, peer, login}
	}
	// Plan 61 §6: a name of a service directly in the zone is the name or below it (not for the first label of such a
	// name: its caller checks the names of the services).
	if kind != nameService {
		checks = append(checks, check{`SELECT 1 FROM service_names WHERE network_id = ?1 AND (name = ?2
			OR name LIKE '%.' || ?2)`, "the name of a service", []any{networkID, name}})
	}
	// Plan 59 §4: a wildcard covers the name, or is below it (a host and a login own the names below them).
	if over, err := wildcardOver(ctx, q, networkID, name, "", false, true); err != nil {
		return err
	} else if over {
		return reject("%s %q is the parent of a wildcard name, or below it", what, name)
	}
	for _, c := range checks {
		var one int
		err := q.QueryRowContext(ctx, c.query, c.args...).Scan(&one)
		switch {
		case err == nil:
			return reject("%s %q is %s", what, name, c.text)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}
	return nil
}

// loginNamesOpen reports whether the gate of question 520 is open (featureLoginNames).
func loginNamesOpen(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureLoginNames)
}

// LoginNamesRecorded reports whether the ratchet recorded the gate of question 520: the server node uses it for the
// preview of a login (the state machine checks again).
func LoginNamesRecorded(ctx context.Context, q querier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, featureLoginNames).Scan(&n)
	return n > 0, err
}

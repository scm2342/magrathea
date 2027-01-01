package statemodel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// Services adds the identities of the services of devices to the model (plan 61 §3, ADR-0093). An identity is a host
// with the device name <service>.<host>, the groups of its service and mg:device-service; nothing of its host (R-01,
// R-02). It follows its host (R-07): it is in the model only while the gate is on, its service is active and its host
// is an operational host of the model without a restriction (auto-restricted, restricted by a document). A host that
// is revoked, suspended, lapsed or pending is not operational. The services are the services of the admins (on devices
// of profiles), and the services that a host requested while an offer of its profile or of a group of its user exists
// (plan 61 §4.2: without an offer the service stops), with only the groups that the offers still have. The audience
// own (§7.2) needs an offer with own of a group of the user.
func Services(ctx context.Context, q Querier, networkID, zone string, model *policy.Model) error {
	var mode, cidr4, cidr6 string
	if err := q.QueryRowContext(ctx, `SELECT device_services, cidr4, cidr6 FROM networks WHERE id = ?`, networkID).
		Scan(&mode, &cidr4, &cidr6); err != nil {
		return err
	}
	if mode == "off" {
		return nil
	}
	hosts := map[string]policy.Host{} // a copy: the loop appends to model.Hosts
	for _, h := range model.Hosts {
		hosts[h.ID] = h
	}
	rows, err := q.QueryContext(ctx, `SELECT i.id, i.name, i.service_id, i.device_id, i.host_number, s.ports,
			coalesce((SELECT u.login FROM devices d JOIN users u ON u.id = d.owner_user_id WHERE d.id = i.device_id
				AND s.own = 1 AND `+ServiceOwnRule+`), '')
		FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ? AND i.removed_ms IS NULL AND s.state = 'active' AND `+serviceOfferRule+`
		ORDER BY i.id`, networkID)
	if err != nil {
		return err
	}
	type identity struct {
		id, name, service, device, ports, own string
		host                                  uint32
	}
	var idents []identity
	for rows.Next() {
		var x identity
		if err := rows.Scan(&x.id, &x.name, &x.service, &x.device, &x.host, &x.ports, &x.own); err != nil {
			rows.Close()
			return err
		}
		idents = append(idents, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	groups := map[string][]string{}
	for _, x := range idents {
		h, ok := hosts[x.device]
		if !ok || !h.Operational || h.Server || slices.Equal(h.Groups, []string{policy.GroupNewDevice}) ||
			slices.Equal(h.Groups, []string{policy.GroupRestricted}) {
			continue
		}
		g, ok := groups[x.service]
		if !ok {
			if g, err = list(ctx, q, qServiceGroupNames, x.service, x.device); err != nil {
				return err
			}
			g = append(g, policy.GroupDeviceService)
			slices.Sort(g)
			groups[x.service] = g
		}
		ip4, ip6, err := LeaseAddrs(cidr4, cidr6, x.host)
		if err != nil {
			return err
		}
		hh := policy.Host{ID: x.id, Device: x.name, CertName: x.name + "." + zone, Groups: slices.Clone(g),
			Operational: true, IP4: ip4, IP6: ip6, Service: x.service}
		if x.own != "" {
			hh.OwnUser = x.own
			for _, p := range strings.Fields(x.ports) {
				n, err := strconv.ParseUint(p, 10, 16)
				if err != nil {
					return fmt.Errorf("statemodel: service %s: port %q", x.service, p)
				}
				hh.OwnPorts = append(hh.OwnPorts, uint32(n))
			}
		}
		model.Hosts = append(model.Hosts, hh)
	}
	return nil
}

// ServiceIdentityPrefix is the prefix of the ID of a service identity (ids.ServiceIdentity): the subject of its
// entitlement.
const ServiceIdentityPrefix = "dsi_"

// KindDeviceService is the kind of the entitlement of a service identity (plan 61 §5).
const KindDeviceService = "device-service"

// serviceHostRule is the follow rule of the entitlement (plan 61 §3, R-07; the same as in Services): the host is an
// active device without a restriction (also without a cause of a gatekeeper, plan 79 §4.4), of a profile or of a user
// who is not disabled.
const serviceHostRule = `d.state = 'active' AND d.restricted_until_ms IS NULL
	AND NOT EXISTS (SELECT 1 FROM restricted_devices rd WHERE rd.device_id = d.id)
	AND (d.owner_profile_id IS NOT NULL OR EXISTS (SELECT 1 FROM users hu WHERE hu.id = d.owner_user_id
		AND hu.state <> 'disabled' AND hu.deleted_ms IS NULL))`

// serviceOfferRule is the rule of the source of a service (s, its identity i): a service of an admin, or the service of
// a host whose profile has an offer, or of a host whose user is in a group with an offer (plan 61 §4.2). The offers
// of groups count only with the gate all (S-435, SR-2026-12-19: profiles stops the services of the devices of users).
const serviceOfferRule = `(s.source = 'admin' OR s.source = 'device' AND (EXISTS (SELECT 1 FROM service_offers o
	JOIN devices od ON od.owner_profile_id = o.target_id WHERE o.network_id = s.network_id AND o.target_kind = 'profile'
		AND od.id = i.device_id) OR EXISTS (SELECT 1 FROM service_offers o JOIN networks onet ON onet.id = o.network_id
		AND onet.device_services = 'all' JOIN groups og ON og.id = o.target_id
		AND og.deleted_ms IS NULL JOIN user_groups oug ON oug.group_id = o.target_id
		JOIN devices od ON od.owner_user_id = oug.user_id WHERE o.network_id = s.network_id AND o.target_kind = 'group'
		AND od.id = i.device_id)))`

// ServiceOwnRule is the rule of the audience own (plan 61 §7.2) for the device d of a user: a group of the user has an
// offer with own.
const ServiceOwnRule = `EXISTS (SELECT 1 FROM service_offers o JOIN groups og ON og.id = o.target_id
	AND og.deleted_ms IS NULL JOIN user_groups oug ON oug.group_id = o.target_id
	WHERE o.network_id = d.network_id AND o.target_kind = 'group' AND o.own = 1 AND oug.user_id = d.owner_user_id)`

// qServiceGroupNames are the names of the groups of a service (?1) on its host (?2): for a service of a host, only the
// groups that the offer of its profile, or an offer of a group of its user, still has.
const qServiceGroupNames = `SELECT g.name FROM service_groups sg JOIN groups g ON g.id = sg.group_id
	JOIN services s ON s.id = sg.service_id
	WHERE sg.service_id = ?1 AND g.deleted_ms IS NULL AND (s.source = 'admin' OR EXISTS (SELECT 1
		FROM service_offer_groups og JOIN devices d ON d.owner_profile_id = og.target_id
		WHERE og.network_id = s.network_id AND og.target_kind = 'profile' AND og.group_id = sg.group_id AND d.id = ?2)
		OR EXISTS (SELECT 1 FROM service_offer_groups og JOIN groups tg ON tg.id = og.target_id AND tg.deleted_ms IS NULL
		JOIN user_groups ug ON ug.group_id = og.target_id JOIN devices d ON d.owner_user_id = ug.user_id
		WHERE og.network_id = s.network_id AND og.target_kind = 'group' AND og.group_id = sg.group_id AND d.id = ?2))
	ORDER BY g.name`

// serviceEntitlement is the entitlement of a service identity (plan 61 §5, kind device-service): the Nebula key that
// the host signed, the device name of the identity in the zone, the groups of the service and mg:device-service, the
// address, the operational lifetime of the host, and the signing key of the identity of the caller with its field service
// (plan 71 §3). nil: the identity is removed or has no key, the service is not
// active, the gate is off, or the host does not follow the rule.
func serviceEntitlement(ctx context.Context, q Querier, id string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6, zone, name, service, device string
	var profile sql.NullString
	var host uint32
	var key, signing []byte
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, n.dns_zone, i.name, i.service_id, i.host_number,
			i.nebula_pubkey, d.owner_profile_id, i.device_id, i.signing_pubkey
		FROM service_identities i JOIN networks n ON n.id = i.network_id JOIN services s ON s.id = i.service_id
		JOIN devices d ON d.id = i.device_id
		WHERE i.id = ? AND i.removed_ms IS NULL AND i.nebula_pubkey IS NOT NULL AND s.state = 'active'
			AND n.device_services <> 'off' AND `+serviceOfferRule+` AND `+serviceHostRule, id).Scan(&netID, &cidr4, &cidr6,
		&zone, &name, &service, &host, &key, &profile, &device, &signing)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	groups, err := list(ctx, q, qServiceGroupNames, service, device)
	if err != nil {
		return nil, err
	}
	groups = append(groups, policy.GroupDeviceService)
	slices.Sort(groups)
	a4, a6, err := LeaseAddrs(cidr4, cidr6, host)
	if err != nil {
		return nil, err
	}
	c4, _ := netip.ParsePrefix(cidr4)
	c6, _ := netip.ParsePrefix(cidr6)
	op, _, err := deviceLifetimes(ctx, q, profile.String)
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: id, Kind: KindDeviceService,
		NebulaPubkey: key, Operational: true, Name: name + "." + zone, Groups: groups,
		Networks:      []string{netip.PrefixFrom(a4, c4.Bits()).String(), netip.PrefixFrom(a6, c6.Bits()).String()},
		MaxLifetimeMs: op.Milliseconds()}
	if len(signing) != 0 {
		// The name has the host: two hosts can have a service with the same label (plan 71 §4).
		e.SigningPubkey, e.K8SService, e.K8SPublicationId = signing, name, id
	}
	return e, nil
}

// ServiceIdentityPermittedSQL is the one condition of the identity of the caller for the service s of the identity i:
// the option, or the audience own with its rule: the flag alone stays when the offer loses own or the user leaves the
// group (S-610). The table of the callers, the statement of the signing key, the state and the review of the limit
// (ADR-0104 item 9) use it.
const ServiceIdentityPermittedSQL = `(` + ServiceIdentityOnSQL + ` OR (s.source = 'device' AND s.own = 1
	AND EXISTS (SELECT 1 FROM devices d WHERE d.id = i.device_id AND ` + ServiceOwnRule + `)))`

// ServiceIdentityStrictSQL is the option identity: strict of the service s of the identity i (plan 77 §4.6): the option
// of a service of an admin; for a service of a device, an offer of its host (the offer of its profile, or an offer of a
// group of its user) has the option. One strict offer is enough: the safe direction.
const ServiceIdentityStrictSQL = `CASE WHEN s.source = 'admin' THEN s.identity_strict = 1 ELSE EXISTS (SELECT 1
		FROM service_offers o JOIN devices od ON od.owner_profile_id = o.target_id WHERE o.network_id = s.network_id
			AND o.target_kind = 'profile' AND o.identity_strict = 1 AND od.id = i.device_id)
		OR EXISTS (SELECT 1 FROM service_offers o JOIN groups og ON og.id = o.target_id AND og.deleted_ms IS NULL
			JOIN user_groups oug ON oug.group_id = o.target_id JOIN devices od ON od.owner_user_id = oug.user_id
			WHERE o.network_id = s.network_id AND o.target_kind = 'group' AND o.identity_strict = 1
				AND od.id = i.device_id)
	END`

// ServiceIdentityOnSQL is the option identity of the service s of the identity i (plan 64 §7): the option of a service
// of an admin; for a service of a device, the option of the offer of its profile, or for a device of a user (S-470):
// an offer of a group of its user has the option, and each group of the service is a group of such an offer (as
// identityFor in the state machine). An offer without the option gives no identity to its groups.
const ServiceIdentityOnSQL = `CASE WHEN s.source = 'admin' THEN s.identity = 1 ELSE EXISTS (SELECT 1
		FROM service_offers o JOIN devices od ON od.owner_profile_id = o.target_id WHERE o.network_id = s.network_id
			AND o.target_kind = 'profile' AND o.identity = 1 AND od.id = i.device_id)
		OR (EXISTS (SELECT 1 FROM service_offers o JOIN groups og ON og.id = o.target_id AND og.deleted_ms IS NULL
			JOIN user_groups oug ON oug.group_id = o.target_id JOIN devices od ON od.owner_user_id = oug.user_id
			WHERE o.network_id = s.network_id AND o.target_kind = 'group' AND o.identity = 1 AND od.id = i.device_id)
		AND NOT EXISTS (SELECT 1 FROM service_groups sg WHERE sg.service_id = s.id AND NOT EXISTS (SELECT 1
			FROM service_offers o JOIN groups og ON og.id = o.target_id AND og.deleted_ms IS NULL
			JOIN user_groups oug ON oug.group_id = o.target_id JOIN devices od ON od.owner_user_id = oug.user_id
			JOIN service_offer_groups osg ON osg.network_id = o.network_id AND osg.target_kind = o.target_kind
				AND osg.target_id = o.target_id AND osg.group_id = sg.group_id
			WHERE o.network_id = s.network_id AND o.target_kind = 'group' AND o.identity = 1 AND od.id = i.device_id)))
	END`

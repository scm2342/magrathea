package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// The requests of the hosts (plan 61 §4.3, use 2): a device of a profile publishes, changes or removes a service of its
// own inside the offer of its profile. The principal is the device: its device key signs the request (question 518).

// maxServiceRequests is the limit of the applied requests of one host in one hour (R-04: in the state).
const maxServiceRequests = 10

// serviceOffer is an offer of a profile or a group (plan 61 §4.2).
type serviceOffer struct {
	own       bool
	max       int
	lifetime  int64
	approval  string
	zoneNames []string
	groups    []string // IDs
}

// loadServiceOffer returns the offer of a target, or nil.
func loadServiceOffer(ctx context.Context, q querier, networkID, kind, target string) (*serviceOffer, error) {
	o := &serviceOffer{}
	var names string
	err := q.QueryRowContext(ctx, `SELECT own, max, lifetime_ms, approval, zone_names FROM service_offers
		WHERE network_id = ? AND target_kind = ? AND target_id = ?`, networkID, kind, target).Scan(&o.own, &o.max,
		&o.lifetime, &o.approval, &names)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	o.zoneNames = splitLines(names)
	o.groups, err = column(ctx, q, `SELECT group_id FROM service_offer_groups WHERE network_id = ? AND target_kind = ?
		AND target_id = ? ORDER BY group_id`, networkID, kind, target)
	return o, err
}

// applyServiceRequest applies the request of a host (plan 61 §4.3): the signature of its device key, the time (later
// than its last request and inside the clock window, R-08), the rate of the state (R-04), then the offer.
func applyServiceRequest(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ServiceRequest{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ServiceRequest")
	}
	r := &signv1.DeviceServiceRequest{}
	if err := proto.Unmarshal(p.GetRequest().GetBody(), r); err != nil {
		return reject("malformed service request")
	}
	if r.GetVersion() != 1 || r.GetNetworkId() != net.id {
		return reject("service request: version %d, network %q", r.GetVersion(), r.GetNetworkId())
	}
	var raw []byte
	var host string
	var profile sql.NullString
	err = a.tx.QueryRowContext(ctx, `SELECT signing_pubkey, name, owner_profile_id FROM devices WHERE id = ?
		AND network_id = ? AND state = 'active'`, r.GetDeviceId(), net.id).Scan(&raw, &host, &profile)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("service request: the host %q is not an active device", r.GetDeviceId())
	} else if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeServiceRequest, p.GetRequest(), sign.DeviceKey(raw)); err != nil {
		return reject("service request: signature: %v", err)
	}
	now := max(a.env.GetSubmittedMs(), a.hwm)
	var last, window, count int64
	err = a.tx.QueryRowContext(ctx, `SELECT last_ms, window_ms, count FROM service_requests WHERE device_id = ?`,
		r.GetDeviceId()).Scan(&last, &window, &count)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	switch {
	case r.GetTimeMs() <= last:
		return reject("service request: not later than the last request of the host")
	case abs(r.GetTimeMs()-now) > maxClockSkewMs:
		return reject("service request: the time is outside the permitted clock difference")
	}
	if now-window >= time.Hour.Milliseconds() {
		window, count = now, 0
	}
	if count >= maxServiceRequests {
		return reject("service request: at most %d requests of a host in one hour", maxServiceRequests)
	}
	c := &changeSet{apply: a, net: net, now: now, author: r.GetDeviceId()}
	if err := c.hostServiceRequest(ctx, r, host, profile); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO service_requests VALUES (?, ?, ?, ?) ON CONFLICT (device_id)
		DO UPDATE SET last_ms = excluded.last_ms, window_ms = excluded.window_ms, count = excluded.count`,
		r.GetDeviceId(), r.GetTimeMs(), window, count+1); err != nil {
		return err
	}
	return checkServices(ctx, a, net.id)
}

// hostService returns the ID and the state of the service of the host with the name ("" when there is none).
func hostService(ctx context.Context, q querier, networkID, device, name string) (id, state string, err error) {
	err = q.QueryRowContext(ctx, `SELECT s.id, s.state FROM services s JOIN service_identities i ON i.service_id = s.id
		WHERE s.network_id = ? AND s.source = 'device' AND s.name = ? AND s.state <> 'removed' AND i.device_id = ?
			AND i.removed_ms IS NULL`, networkID, name, device).Scan(&id, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return id, state, err
}

// hostServiceRequest publishes, changes or removes the service of the host (plan 61 §4.2, §4.3). In this release
// (step c) only a device of a profile publishes. A new service waits for an approver when the offer has approval
// admin, or when a name directly in the zone is outside the patterns of the offer; its identity and its address are
// reserved at once. A change of a service may not add a name outside the patterns of the offer.
func (c *changeSet) hostServiceRequest(ctx context.Context, r *signv1.DeviceServiceRequest, host string,
	profile sql.NullString) error {
	const op = "ServiceRequest"
	if !validName(r.GetName()) {
		return reject("%s: service name %q is not a DNS label", op, r.GetName())
	}
	id, state, err := hostService(ctx, c.tx, c.net.id, r.GetDeviceId(), r.GetName())
	if err != nil {
		return err
	}
	if r.GetRemove() {
		switch {
		case len(r.GetPorts()) > 0 || len(r.GetGroups()) > 0 || len(r.GetZoneNames()) > 0:
			return reject("%s: a removal has only the name", op)
		case id == "":
			return reject("%s: the host has no service %s", op, r.GetName())
		}
		return c.endService(ctx, id) // less access: no offer and no gate are necessary
	}
	if mode, err := deviceServicesMode(ctx, c.tx, c.net.id); err != nil {
		return err
	} else if mode == ServicesOff {
		return reject("%s: the services of devices are off", op)
	}
	if !profile.Valid {
		return reject("%s: only a device of a profile can publish a service in this release", op)
	}
	offer, err := loadServiceOffer(ctx, c.tx, c.net.id, "profile", profile.String)
	if err != nil {
		return err
	}
	if offer == nil {
		return reject("%s: the profile of the host has no service offer", op)
	}
	if err := checkServicePorts(op, r.GetPorts()); err != nil {
		return err
	}
	switch {
	case !sortedUnique(r.GetGroups()):
		return reject("%s: the groups must be sorted, without a duplicate", op)
	case len(r.GetZoneNames()) > maxServiceNames || !sortedUnique(r.GetZoneNames()):
		return reject("%s: the zone names must be sorted, without a duplicate, at most %d", op, maxServiceNames)
	}
	var groups []string // IDs
	for _, name := range r.GetGroups() {
		var g string
		err := c.tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`,
			c.net.id, name).Scan(&g)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(offer.groups, g) {
			return reject("%s: the group %s is not a group of the offer", op, name)
		} else if err != nil {
			return err
		}
		groups = append(groups, g)
	}
	slices.Sort(groups)
	if len(groups) == 0 {
		return reject("%s: a service of a device of a profile needs a group of the offer", op)
	}
	if _, err := c.serviceHost(ctx, op, r.GetDeviceId()); err != nil {
		return err
	}
	var had []string
	if id != "" {
		if had, err = column(ctx, c.tx, `SELECT name FROM service_names WHERE service_id = ?`, id); err != nil {
			return err
		}
	}
	outside := false // a name directly in the zone that the offer does not permit
	for _, n := range r.GetZoneNames() {
		if !matchAnyLabels(offer.zoneNames, n) && !slices.Contains(had, n) {
			outside = true
		}
	}
	switch {
	case id != "" && state == "active" && outside:
		return reject("%s: a name directly in the zone outside the offer needs an approval: remove the service and "+
			"publish it again", op)
	case id == "":
		if err := c.hostServiceQuota(ctx, op, r.GetDeviceId(), offer.max); err != nil {
			return err
		}
		state = "active"
		if offer.approval == "admin" || outside {
			state = "pending"
		}
		sum := sha256.Sum256([]byte(r.GetDeviceId() + "\x00" + r.GetName() + "\x00" + strconv.FormatInt(c.now, 10)))
		nid, err := ids.NewFrom(ids.DeviceService, time.UnixMilli(c.now), bytes.NewReader(sum[:]))
		if err != nil {
			return err
		}
		id = nid
		var end int64
		if offer.lifetime > 0 && state == "active" {
			end = c.now + offer.lifetime
		}
		if err := c.exec(ctx, `INSERT INTO services (id, network_id, name, source, ports, state, created_ms, end_ms)
			VALUES (?, ?, ?, 'device', ?, ?, ?, ?)`, id, c.net.id, r.GetName(), portsLines(r.GetPorts()), state, c.now,
			end); err != nil {
			return err
		}
		if err := c.addServiceIdentity(ctx, op, id, r.GetDeviceId(), r.GetName()+"."+host); err != nil {
			return err
		}
	default:
		if err := c.exec(ctx, `UPDATE services SET ports = ? WHERE id = ?`, portsLines(r.GetPorts()), id); err != nil {
			return err
		}
	}
	return c.setServiceGroupsNames(ctx, op, id, groups, r.GetZoneNames())
}

// setServiceGroupsNames replaces the groups and the names directly in the zone of a service.
func (c *changeSet) setServiceGroupsNames(ctx context.Context, op, id string, groups, names []string) error {
	if err := c.exec(ctx, `DELETE FROM service_groups WHERE service_id = ?`, id); err != nil {
		return err
	}
	for _, g := range groups {
		if err := c.exec(ctx, `INSERT INTO service_groups VALUES (?, ?)`, id, g); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `DELETE FROM service_names WHERE service_id = ?`, id); err != nil {
		return err
	}
	for _, n := range names {
		if err := c.serviceZoneNameFree(ctx, op, n, id); err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO service_names VALUES (?, ?, ?)`, c.net.id, n, id); err != nil {
			return err
		}
	}
	return nil
}

// hostServiceQuota checks the quota of a host (plan 61 §4.2, R-04): at most max services that are not removed, and
// at most two times max identities whose addresses are in use or held.
func (c *changeSet) hostServiceQuota(ctx context.Context, op, device string, most int) error {
	var services, addrs int
	if err := c.tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM services s JOIN service_identities i ON i.service_id = s.id WHERE s.source = 'device'
			AND s.state <> 'removed' AND i.device_id = ?1 AND i.removed_ms IS NULL),
		(SELECT count(*) FROM service_identities i JOIN services s ON s.id = i.service_id
			JOIN ip_allocations a ON a.network_id = i.network_id AND a.host_number = i.host_number
				AND a.device_id IS NULL AND a.node_id IS NULL
			WHERE s.source = 'device' AND i.device_id = ?1 AND (i.removed_ms IS NULL OR a.reuse_after_ms > ?2))`,
		device, c.now).Scan(&services, &addrs); err != nil {
		return err
	}
	switch {
	case services >= most:
		return reject("%s: the host has %d services: the offer permits %d", op, services, most)
	case addrs >= 2*most:
		return reject("%s: the host has %d addresses of services in use or held: wait until they are free", op, addrs)
	}
	return nil
}

// endService removes a service with its identities and its names. The row stays while the addresses are held.
func (c *changeSet) endService(ctx context.Context, id string) error {
	if err := c.endServiceIdentities(ctx, `service_id = ?`, id); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM service_names WHERE service_id = ?`, id); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE services SET state = 'removed', removed_ms = ? WHERE id = ?`, c.now, id)
}

// approveService approves a service that a host requested (plan 61 §4.2; risk class high). The approval names the
// content that the approver saw; the offer of the host must still permit the groups.
func (c *changeSet) approveService(ctx context.Context, o *raftv1.ApproveService) error {
	if err := c.require(rolesAdmin, "ApproveService"); err != nil {
		return err
	}
	const op = "ApproveService"
	var ports, profile string
	var lifetime sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT s.ports, d.owner_profile_id, o.lifetime_ms FROM services s
		JOIN service_identities i ON i.service_id = s.id AND i.removed_ms IS NULL JOIN devices d ON d.id = i.device_id
		LEFT JOIN service_offers o ON o.network_id = s.network_id AND o.target_kind = 'profile'
			AND o.target_id = d.owner_profile_id
		WHERE s.id = ? AND s.network_id = ? AND s.source = 'device' AND s.state = 'pending'`, o.GetId(), c.net.id).Scan(
		&ports, &profile, &lifetime)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("%s: no service %s waits for an approval", op, o.GetId())
	} else if err != nil {
		return err
	}
	if !lifetime.Valid {
		return reject("%s: the profile of the host has no service offer", op)
	}
	groups, err := column(ctx, c.tx, `SELECT group_id FROM service_groups WHERE service_id = ? ORDER BY group_id`, o.GetId())
	if err != nil {
		return err
	}
	names, err := column(ctx, c.tx, `SELECT name FROM service_names WHERE service_id = ? ORDER BY name`, o.GetId())
	if err != nil {
		return err
	}
	if ports != portsLines(o.GetPorts()) || !slices.Equal(groups, o.GetGroups()) ||
		!slices.Equal(names, o.GetZoneNames()) {
		return reject("%s: the service %s changed: look at it again", op, o.GetId())
	}
	offerGroups, err := column(ctx, c.tx, `SELECT group_id FROM service_offer_groups WHERE network_id = ?
		AND target_kind = 'profile' AND target_id = ?`, c.net.id, profile)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if !slices.Contains(offerGroups, g) {
			return reject("%s: the group %s is not a group of the offer any more", op, g)
		}
	}
	var end int64
	if lifetime.Int64 > 0 {
		end = c.now + lifetime.Int64
	}
	return c.exec(ctx, `UPDATE services SET state = 'active', end_ms = ? WHERE id = ?`, end, o.GetId())
}

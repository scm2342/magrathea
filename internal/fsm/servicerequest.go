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

// The requests of the hosts (plan 61 §4.3, use 2 and 3): a device publishes, changes, stops, starts or removes a service
// of its own inside the offer of its profile, or inside the offers of the groups of its user. The principal is the
// device: its device key signs the request (question 518).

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
	identity  bool     // the identity of the caller for the backends (plan 64 §7): one offer has it
	// identityGroups are the groups (IDs) of the offers with the identity (S-470): a service has the identity only
	// when each of its groups is one of them.
	identityGroups []string
}

// identityFor reports whether a service with the groups (IDs) has the identity of the caller (S-470): the offer has
// the option, and each group of the service comes from an offer with the option.
func (o *serviceOffer) identityFor(groups []string) bool {
	if o == nil || !o.identity {
		return false
	}
	for _, g := range groups {
		if !slices.Contains(o.identityGroups, g) {
			return false
		}
	}
	return true
}

// hostServiceOffer returns the offer of a host, or nil: the offer of its profile, or for a device of a user the union
// of the offers of the groups of the user (as the WireGuard offers, plan 58 §2): all their groups, own when one
// offer has it, the largest max, the longest lifetime, no approval when one offer does not need it. An offer of a
// group has no names directly in the zone. The identity of the caller is not a union of the options: it follows the
// groups of the service (identityFor, S-470).
func hostServiceOffer(ctx context.Context, q querier, networkID string, profile, user sql.NullString) (*serviceOffer,
	error) {
	if profile.Valid {
		return loadServiceOffer(ctx, q, networkID, "profile", profile.String)
	}
	targets, err := column(ctx, q, `SELECT o.target_id FROM service_offers o JOIN user_groups ug ON ug.group_id = o.target_id
		JOIN groups g ON g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? AND o.target_kind = 'group' AND ug.user_id = ? ORDER BY o.target_id`, networkID, user.String)
	if err != nil || len(targets) == 0 {
		return nil, err
	}
	out := &serviceOffer{approval: "admin"}
	for _, t := range targets {
		o, err := loadServiceOffer(ctx, q, networkID, "group", t)
		if err != nil {
			return nil, err
		}
		out.own = out.own || o.own
		out.identity = out.identity || o.identity // plan 64 §7; identityFor checks the groups (S-470)
		out.identityGroups = append(out.identityGroups, o.identityGroups...)
		out.max = max(out.max, o.max)
		out.lifetime = max(out.lifetime, o.lifetime)
		if o.approval == "none" {
			out.approval = "none"
		}
		out.groups = append(out.groups, o.groups...)
	}
	slices.Sort(out.groups)
	out.groups = slices.Compact(out.groups)
	slices.Sort(out.identityGroups)
	out.identityGroups = slices.Compact(out.identityGroups)
	return out, nil
}

// loadServiceOffer returns the offer of a target, or nil.
func loadServiceOffer(ctx context.Context, q querier, networkID, kind, target string) (*serviceOffer, error) {
	o := &serviceOffer{}
	var names string
	err := q.QueryRowContext(ctx, `SELECT own, max, lifetime_ms, approval, zone_names, identity FROM service_offers
		WHERE network_id = ? AND target_kind = ? AND target_id = ?`, networkID, kind, target).Scan(&o.own, &o.max,
		&o.lifetime, &o.approval, &names, &o.identity)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	o.zoneNames = splitLines(names)
	o.groups, err = column(ctx, q, `SELECT group_id FROM service_offer_groups WHERE network_id = ? AND target_kind = ?
		AND target_id = ? ORDER BY group_id`, networkID, kind, target)
	if o.identity {
		o.identityGroups = o.groups
	}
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
	var profile, user, login sql.NullString
	err = a.tx.QueryRowContext(ctx, `SELECT d.signing_pubkey, d.name, d.owner_profile_id, d.owner_user_id, u.login
		FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id AND u.state <> 'disabled' AND u.deleted_ms IS NULL
		WHERE d.id = ? AND d.network_id = ? AND d.state = 'active'`, r.GetDeviceId(), net.id).Scan(&raw, &host, &profile,
		&user, &login)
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
	// S-434 (SR-2026-12-19): a stop and a removal are the safe direction: the limit does not refuse them, and they do
	// not count.
	safe := r.GetStop() || r.GetRemove()
	if !safe && count >= maxServiceRequests {
		return reject("service request: at most %d requests of a host in one hour", maxServiceRequests)
	}
	if !safe {
		count++
	}
	c := &changeSet{apply: a, net: net, now: now, author: r.GetDeviceId()}
	if user.Valid && !login.Valid {
		return reject("service request: the user of the host is disabled or removed")
	}
	h := serviceRequestHost{id: r.GetDeviceId(), name: host, profile: profile, user: user, login: login.String}
	if err := c.hostServiceRequest(ctx, r, h); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO service_requests VALUES (?, ?, ?, ?) ON CONFLICT (device_id)
		DO UPDATE SET last_ms = excluded.last_ms, window_ms = excluded.window_ms, count = excluded.count`,
		r.GetDeviceId(), r.GetTimeMs(), window, count); err != nil {
		return err
	}
	if err := checkServices(ctx, a, net.id); err != nil {
		return err
	}
	// S-431 (SR-2026-12-19): as a change set, a request of a device must leave a state that compiles; else no device
	// gets a new configuration and no change set is possible.
	if _, err := compileState(ctx, a.tx, net.id); err != nil {
		return reject("service request: the network does not compile after the request: %v", err)
	}
	return nil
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

// serviceRequestHost is the host of a request: a device of a profile, or a device of a user (with the login).
type serviceRequestHost struct {
	id, name      string
	profile, user sql.NullString
	login         string
}

// identityName is the device name of the identity of the service name on the host (question 516): <name>.<host>, or
// <name>.<host>.<login> on a device of a user.
func (h serviceRequestHost) identityName(name string) string {
	if h.user.Valid {
		return name + "." + h.name + "." + h.login
	}
	return name + "." + h.name
}

// hostServiceRequest publishes, changes, stops, starts or removes the service of the host (plan 61 §4.2, §4.3, §9).
// A new service waits for an approver when the offer has approval admin and the service has a group, or when a name
// directly in the zone is outside the patterns of the offer; its identity and its address are reserved at once. A
// service with only the audience own never waits. A change of an active service may not add a name outside the
// patterns of the offer, nor a group when the offer needs an approval. A stopped service keeps its identity, its
// name and its address; a publish starts it again with a new end (without an approval when it has no new group).
func (c *changeSet) hostServiceRequest(ctx context.Context, r *signv1.DeviceServiceRequest, h serviceRequestHost) error {
	const op = "ServiceRequest"
	if !validName(r.GetName()) {
		return reject("%s: service name %q is not a DNS label", op, r.GetName())
	}
	id, state, err := hostService(ctx, c.tx, c.net.id, h.id, r.GetName())
	if err != nil {
		return err
	}
	if r.GetRemove() || r.GetStop() {
		switch {
		case r.GetRemove() && r.GetStop():
			return reject("%s: remove or stop, not both", op)
		case len(r.GetPorts()) > 0 || len(r.GetGroups()) > 0 || len(r.GetZoneNames()) > 0 || r.GetOwn() ||
			r.GetLifetimeMs() != 0:
			return reject("%s: a removal or a stop has only the name", op)
		case id == "":
			return reject("%s: the host has no service %s", op, r.GetName())
		case r.GetRemove():
			return c.endService(ctx, id) // less access: no offer and no gate are necessary
		case state != "active":
			return reject("%s: the service %s is %s, not active", op, r.GetName(), state)
		}
		return c.exec(ctx, `UPDATE services SET state = 'stopped', end_ms = ? WHERE id = ?`, c.now, id)
	}
	if mode, err := deviceServicesMode(ctx, c.tx, c.net.id); err != nil {
		return err
	} else if mode == ServicesOff || mode == ServicesProfiles && h.user.Valid {
		return reject("%s: the services of devices of users are off", op)
	}
	offer, err := hostServiceOffer(ctx, c.tx, c.net.id, h.profile, h.user)
	if err != nil {
		return err
	}
	if offer == nil {
		if h.user.Valid {
			return reject("%s: no group of the user of the host has a service offer", op)
		}
		return reject("%s: the profile of the host has no service offer", op)
	}
	if err := checkServicePorts(op, r.GetPorts()); err != nil {
		return err
	}
	life := r.GetLifetimeMs()
	switch {
	case !sortedUnique(r.GetGroups()):
		return reject("%s: the groups must be sorted, without a duplicate", op)
	case len(r.GetZoneNames()) > maxServiceNames || !sortedUnique(r.GetZoneNames()):
		return reject("%s: the zone names must be sorted, without a duplicate, at most %d", op, maxServiceNames)
	case r.GetOwn() && !h.user.Valid:
		return reject("%s: the audience own is only for a device of a user", op)
	case r.GetOwn() && !offer.own:
		return reject("%s: no offer of the groups of the user has the audience own", op)
	case len(r.GetZoneNames()) > 0 && h.user.Valid:
		return reject("%s: a service of a device of a user has no names directly in the zone", op)
	case life < 0 || offer.lifetime > 0 && life > offer.lifetime:
		return reject("%s: the lifetime %v is longer than the offer permits (%v)", op,
			time.Duration(life)*time.Millisecond, time.Duration(offer.lifetime)*time.Millisecond)
	case life != 0 && life < minServiceLifetime.Milliseconds():
		return reject("%s: the lifetime must be at least %v", op, minServiceLifetime)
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
	switch {
	case len(groups) == 0 && !h.user.Valid:
		return reject("%s: a service of a device of a profile needs a group of the offer", op)
	case len(groups) == 0 && !r.GetOwn():
		return reject("%s: a service needs a group of the offer or the audience own", op)
	}
	if _, err := c.serviceHost(ctx, op, h.id, true); err != nil {
		return err
	}
	var had, hadGroups []string
	if id != "" {
		if had, err = column(ctx, c.tx, `SELECT name FROM service_names WHERE service_id = ?`, id); err != nil {
			return err
		}
		if hadGroups, err = column(ctx, c.tx, `SELECT group_id FROM service_groups WHERE service_id = ?`, id); err != nil {
			return err
		}
	}
	outside := false // a name directly in the zone that the offer does not permit
	for _, n := range r.GetZoneNames() {
		if !matchAnyLabels(offer.zoneNames, n) && !slices.Contains(had, n) {
			outside = true
		}
	}
	newGroup := slices.ContainsFunc(groups, func(g string) bool { return !slices.Contains(hadGroups, g) })
	approval := offer.approval == "admin" && len(groups) > 0
	end := func() int64 {
		switch {
		case life > 0:
			return c.now + life
		case offer.lifetime > 0:
			return c.now + offer.lifetime
		}
		return 0
	}
	switch {
	case id != "" && state == "active" && outside:
		return reject("%s: a name directly in the zone outside the offer needs an approval: remove the service and "+
			"publish it again", op)
	case id != "" && state == "active" && approval && newGroup:
		return reject("%s: a new group needs an approval: remove the service and publish it again", op)
	case id == "":
		if err := c.hostServiceQuota(ctx, op, h.id, offer.max); err != nil {
			return err
		}
		state = "active"
		if approval || outside {
			state = "pending"
		}
		sum := sha256.Sum256([]byte(h.id + "\x00" + r.GetName() + "\x00" + strconv.FormatInt(c.now, 10)))
		nid, err := ids.NewFrom(ids.DeviceService, time.UnixMilli(c.now), bytes.NewReader(sum[:]))
		if err != nil {
			return err
		}
		id = nid
		var e int64
		if state == "active" {
			e = end()
		}
		if err := c.exec(ctx, `INSERT INTO services (id, network_id, name, source, ports, own, state, created_ms, end_ms,
			lifetime_ms) VALUES (?, ?, ?, 'device', ?, ?, ?, ?, ?, ?)`, id, c.net.id, r.GetName(), portsLines(r.GetPorts()),
			r.GetOwn(), state, c.now, e, life); err != nil {
			return err
		}
		if err := c.addServiceIdentity(ctx, op, id, h.id, h.identityName(r.GetName())); err != nil {
			return err
		}
	case state == "stopped":
		next := "active"
		if outside || approval && newGroup {
			next = "pending"
		}
		var e int64
		if next == "active" {
			e = end()
		}
		if err := c.exec(ctx, `UPDATE services SET ports = ?, own = ?, state = ?, end_ms = ?, lifetime_ms = ? WHERE id = ?`,
			portsLines(r.GetPorts()), r.GetOwn(), next, e, life, id); err != nil {
			return err
		}
	default: // a change of an active or a pending service: the end stays
		if err := c.exec(ctx, `UPDATE services SET ports = ?, own = ?, lifetime_ms = ? WHERE id = ?`,
			portsLines(r.GetPorts()), r.GetOwn(), life, id); err != nil {
			return err
		}
	}
	// S-442 (SR-2026-12-19): the new names of a service that waits stay in the request until the approval.
	if wait, err := c.waitingService(ctx, id); err != nil {
		return err
	} else if wait {
		return c.setPendingGroupsNames(ctx, op, id, groups, r.GetZoneNames(), had)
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
	var ports string
	var life int64
	var profile, user sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT s.ports, s.lifetime_ms, d.owner_profile_id, d.owner_user_id FROM services s
		JOIN service_identities i ON i.service_id = s.id AND i.removed_ms IS NULL JOIN devices d ON d.id = i.device_id
		WHERE s.id = ? AND s.network_id = ? AND s.source = 'device' AND s.state = 'pending'`, o.GetId(), c.net.id).Scan(
		&ports, &life, &profile, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("%s: no service %s waits for an approval", op, o.GetId())
	} else if err != nil {
		return err
	}
	offer, err := hostServiceOffer(ctx, c.tx, c.net.id, profile, user)
	if err != nil {
		return err
	}
	if offer == nil {
		return reject("%s: the host has no service offer any more", op)
	}
	groups, err := column(ctx, c.tx, `SELECT group_id FROM service_groups WHERE service_id = ? ORDER BY group_id`, o.GetId())
	if err != nil {
		return err
	}
	names, waiting, err := serviceRequestedNames(ctx, c.tx, o.GetId())
	if err != nil {
		return err
	}
	if ports != portsLines(o.GetPorts()) || !slices.Equal(groups, o.GetGroups()) ||
		!slices.Equal(names, o.GetZoneNames()) {
		return reject("%s: the service %s changed: look at it again", op, o.GetId())
	}
	if err := c.reservePendingNames(ctx, op, o.GetId(), waiting); err != nil { // S-442
		return err
	}
	for _, g := range groups {
		if !slices.Contains(offer.groups, g) {
			return reject("%s: the group %s is not a group of the offer any more", op, g)
		}
	}
	if offer.identityFor(groups) && len(groups) > 0 {
		c.extraWarnings = append(c.extraWarnings, "the offer of the host gives the identity of the caller to the "+
			"backend: "+identityWarning)
	}
	// The end: the lifetime that the host requested, at most the lifetime of the offer now.
	switch {
	case offer.lifetime > 0 && (life == 0 || life > offer.lifetime):
		life = offer.lifetime
	}
	var end int64
	if life > 0 {
		end = c.now + life
	}
	return c.exec(ctx, `UPDATE services SET state = 'active', end_ms = ? WHERE id = ?`, end, o.GetId())
}

package fsm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// The services of a device (plan 61, ADR-0093): the gate, the offers, the services that an admin defines and their
// identities. A service identity is not a row of devices and has no signing key (R-02).

// The limits of a service and of an offer (technical defaults, plan 61 §4).
const (
	maxServicePorts    = 16
	maxServiceHosts    = 16
	maxServiceNames    = 16
	maxOfferServices   = 100
	minServiceLifetime = 5 * time.Minute
	// MaxServiceLifetime is the longest lifetime of an offer (plan 61 §4.2).
	MaxServiceLifetime = 30 * 24 * time.Hour
)

// FeatureServiceIdentity is the gate of the identity of the caller (plan 64 §9, ADR-0095): the option identity of a
// service and of an offer, and the table of the callers in the bundle of a host. A node of release 0.51 does not know
// them.
const FeatureServiceIdentity = "services/identity"

// FeatureServiceIdentitySigned is the gate of the signed identity of the caller for a TCP backend (plan 71 §5,
// ADR-0101): ServiceKeys version 2 with the signing key of a service identity.
const FeatureServiceIdentitySigned = "services/identity-signed"

// identityReview is the text of the review of the identity of the caller, one text for both kinds (plan 64 §7, plan
// 66 §4): who learns ("the host", "the cluster <name>") and the groups ("these groups", "the groups of these
// Services"). The table of the callers has each source that a rule of the policy admits to the groups of the service
// (S-471): not only the members of a group, and a later change of the policy can add sources.
const identityReview = "%s learns the logins and devices of each source that the policy admits to %s, also after a " +
	"later change of the policy"

// identityWarning is the review text of a service of a device or an offer.
var identityWarning = fmt.Sprintf(identityReview, "the host", "these groups")

// strictWarning is the review text of the option identity: strict (plan 77 §4.6).
const strictWarning = "the host learns the logins, the devices and the keys of each source (identity: strict: the " +
	"table of the callers, with the limit)"

// checkStrictGate refuses the option identity: strict while a server node does not know it (plan 77 §4.6): a node
// of an older release ignores the field, and its state would differ.
func (c *changeSet) checkStrictGate(ctx context.Context, op string) error {
	if open, err := gateOpen(ctx, c.apply, FeatureIdentityCert); err != nil {
		return err
	} else if !open {
		return reject("%s: identity: strict needs all server nodes with the feature %s", op, FeatureIdentityCert)
	}
	return nil
}

// checkIdentityGate refuses the option identity while a server node does not know it.
func (c *changeSet) checkIdentityGate(ctx context.Context, op string) error {
	if open, err := gateOpen(ctx, c.apply, FeatureServiceIdentity); err != nil {
		return err
	} else if !open {
		return reject("%s: the identity of the caller needs all server nodes with the feature %s", op,
			FeatureServiceIdentity)
	}
	return nil
}

// The modes of the gate device_services (plan 61 §4.2).
const (
	ServicesOff      = "off"
	ServicesProfiles = "profiles"
	ServicesAll      = "all"
)

// deviceServicesMode returns the gate of the network.
func deviceServicesMode(ctx context.Context, q querier, networkID string) (string, error) {
	var mode string
	err := q.QueryRowContext(ctx, `SELECT device_services FROM networks WHERE id = ?`, networkID).Scan(&mode)
	return mode, err
}

// setDeviceServices sets the gate (risk class critical to turn it on). Off stops the services; their objects stay.
func (c *changeSet) setDeviceServices(ctx context.Context, o *raftv1.SetDeviceServices) error {
	if err := c.require(rolesAdmin, "SetDeviceServices"); err != nil {
		return err
	}
	switch o.GetMode() {
	case ServicesOff, ServicesProfiles, ServicesAll:
	default:
		return reject("SetDeviceServices: mode %q (off, profiles or all)", o.GetMode())
	}
	return c.exec(ctx, `UPDATE networks SET device_services = ? WHERE id = ?`, o.GetMode(), c.net.id)
}

// deviceServicesBefore returns the gate as a SetDeviceServices (for the undo).
func deviceServicesBefore(ctx context.Context, q querier, networkID string) (*raftv1.SetDeviceServices, error) {
	mode, err := deviceServicesMode(ctx, q, networkID)
	return &raftv1.SetDeviceServices{Mode: mode}, err
}

// putServiceOffer sets or clears the offer of a profile or a group (plan 61 §4.2; risk class critical).
func (c *changeSet) putServiceOffer(ctx context.Context, o *raftv1.PutServiceOffer) error {
	if err := c.require(rolesAdmin, "PutServiceOffer"); err != nil {
		return err
	}
	profile := o.GetTargetKind() == "profile"
	switch o.GetTargetKind() {
	case "profile":
		if err := c.mustExist(ctx, "profile", o.GetTargetId(), qProfile); err != nil {
			return err
		}
		if k8s, err := c.exists(ctx, `SELECT 1 FROM k8s_clusters WHERE profile_id = ?`, o.GetTargetId()); err != nil {
			return err
		} else if k8s {
			return reject("PutServiceOffer: the profile %s is the profile of a Kubernetes cluster", o.GetTargetId())
		}
	case "group":
		if err := c.mustExist(ctx, "group", o.GetTargetId(), qGroup); err != nil {
			return err
		}
	default:
		return reject("PutServiceOffer: target kind %q (profile or group)", o.GetTargetKind())
	}
	if o.GetClear() {
		if len(o.GetGroups()) > 0 || o.GetOwn() || o.GetMax() != 0 || o.GetLifetimeMs() != 0 || o.GetApproval() != "" ||
			len(o.GetZoneNames()) > 0 || o.GetIdentity() || o.GetIdentityStrict() {
			return reject("PutServiceOffer: a clear has no other fields")
		}
		return c.exec(ctx, `DELETE FROM service_offers WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
			c.net.id, o.GetTargetKind(), o.GetTargetId())
	}
	life := time.Duration(o.GetLifetimeMs()) * time.Millisecond
	switch {
	case !sortedUnique(o.GetGroups()):
		return reject("PutServiceOffer: the groups must be sorted, without a duplicate")
	case o.GetOwn() && profile:
		return reject("PutServiceOffer: the audience own is only for the offer of a group (the devices of a user)")
	case o.GetMax() < 1 || o.GetMax() > maxOfferServices:
		return reject("PutServiceOffer: max %d (1 to %d services of one device)", o.GetMax(), maxOfferServices)
	case life < 0 || life > MaxServiceLifetime || life != 0 && life < minServiceLifetime:
		return reject("PutServiceOffer: lifetime %v (0: no end, else %v to %v)", life, minServiceLifetime,
			MaxServiceLifetime)
	case life == 0 && !profile:
		return reject("PutServiceOffer: the offer of a group needs a lifetime (at most %v)", MaxServiceLifetime)
	case o.GetApproval() != "admin" && o.GetApproval() != "none":
		return reject("PutServiceOffer: approval %q (admin or none)", o.GetApproval())
	case len(o.GetZoneNames()) > 0 && !profile:
		return reject("PutServiceOffer: names directly in the zone are only for the offer of a profile (plan 61 §6)")
	case len(o.GetZoneNames()) > maxK8sPatterns || !sortedUnique(o.GetZoneNames()):
		return reject("PutServiceOffer: the zone names must be sorted, without a duplicate, at most %d",
			maxK8sPatterns)
	case len(o.GetGroups()) == 0 && !o.GetOwn():
		return reject("PutServiceOffer: an offer needs a group or the audience own")
	case o.GetIdentityStrict() && !o.GetIdentity() && !o.GetOwn():
		return reject("PutServiceOffer: identity: strict needs the option identity or the audience own")
	}
	for _, p := range o.GetZoneNames() {
		if !validNamePattern(p) {
			return reject("PutServiceOffer: zone name pattern %q (labels of a-z, 0-9, '-' and '*')", p)
		}
	}
	for _, g := range o.GetGroups() {
		if err := c.mustExist(ctx, "group", g, qGroup); err != nil {
			return err
		}
	}
	if o.GetApproval() == "none" {
		c.extraWarnings = append(c.extraWarnings, "the service offer of the "+o.GetTargetKind()+" "+o.GetTargetId()+
			" has no approval: its devices publish services without a person")
	}
	if o.GetIdentity() {
		if err := c.checkIdentityGate(ctx, "PutServiceOffer"); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, "the service offer of the "+o.GetTargetKind()+" "+o.GetTargetId()+
			" gives the identity of the caller to the backends: "+identityWarning)
	}
	if o.GetIdentityStrict() {
		if err := c.checkStrictGate(ctx, "PutServiceOffer"); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, "the service offer of the "+o.GetTargetKind()+" "+o.GetTargetId()+
			": "+strictWarning)
	}
	if err := c.exec(ctx, `INSERT INTO service_offers (network_id, target_kind, target_id, own, max, lifetime_ms,
			approval, zone_names, identity, identity_strict) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (network_id, target_kind, target_id) DO UPDATE SET own = excluded.own, max = excluded.max,
			lifetime_ms = excluded.lifetime_ms, approval = excluded.approval, zone_names = excluded.zone_names,
			identity = excluded.identity, identity_strict = excluded.identity_strict`,
		c.net.id, o.GetTargetKind(), o.GetTargetId(), o.GetOwn(), o.GetMax(), o.GetLifetimeMs(), o.GetApproval(),
		strings.Join(o.GetZoneNames(), "\n"), o.GetIdentity(), o.GetIdentityStrict()); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM service_offer_groups WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
		c.net.id, o.GetTargetKind(), o.GetTargetId()); err != nil {
		return err
	}
	for _, g := range o.GetGroups() {
		if err := c.exec(ctx, `INSERT INTO service_offer_groups VALUES (?, ?, ?, ?)`, c.net.id, o.GetTargetKind(),
			o.GetTargetId(), g); err != nil {
			return err
		}
	}
	return nil
}

// serviceOfferBefore returns an offer as a PutServiceOffer (for the undo); a clear when there is none.
func serviceOfferBefore(ctx context.Context, q querier, networkID, kind, target string) (*raftv1.PutServiceOffer, error) {
	o := &raftv1.PutServiceOffer{TargetKind: kind, TargetId: target}
	var names string
	err := q.QueryRowContext(ctx, `SELECT own, max, lifetime_ms, approval, zone_names, identity, identity_strict
		FROM service_offers WHERE network_id = ? AND target_kind = ? AND target_id = ?`, networkID, kind, target).
		Scan(&o.Own, &o.Max, &o.LifetimeMs, &o.Approval, &names, &o.Identity, &o.IdentityStrict)
	if errors.Is(err, sql.ErrNoRows) {
		o.Clear = true
		return o, nil
	} else if err != nil {
		return nil, err
	}
	o.ZoneNames = splitLines(names)
	o.Groups, err = column(ctx, q, `SELECT group_id FROM service_offer_groups WHERE network_id = ? AND target_kind = ?
		AND target_id = ? ORDER BY group_id`, networkID, kind, target)
	return o, err
}

// serviceHost checks the host of a service (plan 61 §4.1, §11): an active device of a profile (users: also of a user,
// the request of the device itself, §4.3) with an agent that reports the capability service-proxy (not an unmanaged
// device, not a proxy of Kubernetes). It returns the name of the device.
func (c *changeSet) serviceHost(ctx context.Context, op, device string, users bool) (string, error) {
	var name string
	err := c.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ? AND network_id = ? AND state = 'active'
		AND (owner_profile_id IS NOT NULL OR ?)`, device, c.net.id, users).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", reject("%s: %s is not an active device of a profile", op, device)
	} else if err != nil {
		return "", err
	}
	for _, q := range []string{`SELECT 1 FROM unmanaged_devices WHERE device_id = ?`,
		`SELECT 1 FROM k8s_proxies WHERE device_id = ?`, `SELECT 1 FROM workload_instances WHERE device_id = ?`} {
		if no, err := c.exists(ctx, q, device); err != nil {
			return "", err
		} else if no {
			return "", reject("%s: the device %s has no agent of its own (an unmanaged device, a proxy or an instance "+
				"of a workload class)", op, name)
		}
	}
	features, err := column(ctx, c.tx, `SELECT features FROM device_postures WHERE device_id = ?`, device)
	if err != nil {
		return "", err
	}
	if len(features) == 0 || !slices.Contains(strings.Split(features[0], "\n"), devfeature.ServiceProxy) {
		return "", reject("%s: the agent of the device %s does not report %s (an older agent, or not Linux)", op, name,
			devfeature.ServiceProxy)
	}
	return name, nil
}

// checkServicePorts checks the TCP ports of a service: sorted, unique, 1 to 65535.
func checkServicePorts(op string, ports []uint32) error {
	if len(ports) == 0 || len(ports) > maxServicePorts {
		return reject("%s: 1 to %d ports", op, maxServicePorts)
	}
	for i, p := range ports {
		if p < 1 || p > 65535 || i > 0 && p <= ports[i-1] {
			return reject("%s: the ports must be 1 to 65535, sorted, without a duplicate", op)
		}
	}
	return nil
}

// portsLines is the column ports: one port on each line.
func portsLines(ports []uint32) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.FormatUint(uint64(p), 10)
	}
	return strings.Join(s, "\n")
}

// putService adds or changes a service of an admin (plan 61 §4.1; risk class high). The name of a service does not
// change. Each host gets one identity with the device name <name>.<host> and the lowest free address; an identity of a
// host that is not in the list any more ends (its address is held until the end of its last certificate).
func (c *changeSet) putService(ctx context.Context, o *raftv1.PutService) error {
	if err := c.require(rolesAdmin, "PutService"); err != nil {
		return err
	}
	const op = "PutService"
	switch {
	case !ids.Valid(ids.DeviceService, o.GetId()):
		return reject("%s: service ID %q invalid", op, o.GetId())
	case !validName(o.GetName()):
		return reject("%s: service name %q is not a DNS label", op, o.GetName())
	case len(o.GetHostIds()) == 0 || len(o.GetHostIds()) > maxServiceHosts || !sortedUnique(o.GetHostIds()):
		return reject("%s: 1 to %d hosts, sorted, without a duplicate", op, maxServiceHosts)
	case !sortedUnique(o.GetGroups()):
		return reject("%s: the groups must be sorted, without a duplicate", op)
	case len(o.GetZoneNames()) > maxServiceNames || !sortedUnique(o.GetZoneNames()):
		return reject("%s: the zone names must be sorted, without a duplicate, at most %d", op, maxServiceNames)
	case o.GetIdentityStrict() && !o.GetIdentity():
		return reject("%s: identity: strict needs the option identity", op)
	}
	if err := checkServicePorts(op, o.GetPorts()); err != nil {
		return err
	}
	if mode, err := deviceServicesMode(ctx, c.tx, c.net.id); err != nil {
		return err
	} else if mode == ServicesOff {
		return reject("%s: the services of devices are off (magrathea admin service gate)", op)
	}
	for _, g := range o.GetGroups() {
		if err := c.mustExist(ctx, "group", g, qGroup); err != nil {
			return err
		}
	}
	var name, source, state string
	err := c.tx.QueryRowContext(ctx, `SELECT name, source, state FROM services WHERE id = ? AND network_id = ?`,
		o.GetId(), c.net.id).Scan(&name, &source, &state)
	existing := err == nil
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	case existing && (source != "admin" || state == "removed"):
		return reject("%s: the service %s is removed or is not a service of an admin", op, o.GetId())
	case existing && name != o.GetName():
		return reject("%s: the name of a service does not change (remove it and add a new one)", op)
	}
	if dup, err := c.exists(ctx, `SELECT 1 FROM services WHERE network_id = ? AND name = ? AND id <> ?
		AND source = 'admin' AND state <> 'removed'`, c.net.id, o.GetName(), o.GetId()); err != nil {
		return err
	} else if dup {
		return reject("%s: a service %q exists", op, o.GetName())
	}
	hosts := map[string]string{} // device ID -> device name
	for _, h := range o.GetHostIds() {
		if hosts[h], err = c.serviceHost(ctx, op, h, false); err != nil {
			return err
		}
	}
	if o.GetIdentity() {
		if err := c.checkIdentityGate(ctx, op); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, "the service "+o.GetName()+" gives the identity of the caller to "+
			"its backends: "+identityWarning)
	}
	if o.GetIdentityStrict() {
		if err := c.checkStrictGate(ctx, op); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, "the service "+o.GetName()+": "+strictWarning)
	}
	if existing {
		err = c.exec(ctx, `UPDATE services SET ports = ?, identity = ?, identity_strict = ? WHERE id = ?`,
			portsLines(o.GetPorts()), o.GetIdentity(), o.GetIdentityStrict(), o.GetId())
	} else {
		err = c.exec(ctx, `INSERT INTO services (id, network_id, name, source, ports, state, created_ms, identity,
			identity_strict) VALUES (?, ?, ?, 'admin', ?, 'active', ?, ?, ?)`, o.GetId(), c.net.id, o.GetName(),
			portsLines(o.GetPorts()), c.now, o.GetIdentity(), o.GetIdentityStrict())
	}
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM service_groups WHERE service_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, g := range o.GetGroups() {
		if err := c.exec(ctx, `INSERT INTO service_groups VALUES (?, ?)`, o.GetId(), g); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `DELETE FROM service_names WHERE service_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, n := range o.GetZoneNames() {
		if err := c.serviceZoneNameFree(ctx, op, n, o.GetId()); err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO service_names VALUES (?, ?, ?)`, c.net.id, n, o.GetId()); err != nil {
			return err
		}
	}
	old, err := column(ctx, c.tx, `SELECT device_id FROM service_identities WHERE service_id = ? AND removed_ms IS NULL
		ORDER BY device_id`, o.GetId())
	if err != nil {
		return err
	}
	for _, d := range old {
		if _, keep := hosts[d]; !keep {
			if err := c.endServiceIdentities(ctx, `service_id = ? AND device_id = ?`, o.GetId(), d); err != nil {
				return err
			}
		}
	}
	for _, d := range o.GetHostIds() {
		if !slices.Contains(old, d) {
			if err := c.addServiceIdentity(ctx, op, o.GetId(), d, o.GetName()+"."+hosts[d]); err != nil {
				return err
			}
		}
	}
	return nil
}

// addServiceIdentity adds the identity of a service on a host: the device name (relative to the zone) and the lowest
// free address, held while the identity exists (as the address of a bridge identity, plan 61 §5). The ID comes from
// the service, the host and the number of earlier identities of the pair: each node and each review computes the same
// one.
func (c *changeSet) addServiceIdentity(ctx context.Context, op, service, device, name string) error {
	if !validZone(name) {
		return reject("%s: the device name %s of the identity has a label of more than 63 characters", op, name)
	}
	if taken, err := serviceIdentityNameTaken(ctx, c.tx, c.net.id, name); err != nil {
		return err
	} else if taken {
		return reject("%s: the name %s is not free", op, name)
	}
	// S-431 (SR-2026-12-19): a host of a profile whose name is a login (an old collision from before the gate of
	// question 520) can not have a service: <svc>.<host> is the name of a device of that user (plan 61 §6).
	var one int
	switch err := c.tx.QueryRowContext(ctx, `SELECT 1 FROM devices d JOIN users u ON u.network_id = d.network_id
		AND (u.login = d.name OR u.removed_login = d.name) WHERE d.id = ? AND d.owner_user_id IS NULL`, device).
		Scan(&one); {
	case err == nil:
		return reject("%s: the name of the host is the login of a user: rename the host first", op)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	hosts, err := findFreeHosts(ctx, c.tx, c.net.id, c.now, 1, "", false)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return ErrPoolFull
	}
	// The ID does not depend on the time of the entry: the review before the apply shows the same hosts, and the
	// approvals sign them. The rows of ended identities stay, so the count makes each ID new.
	var earlier int64
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM service_identities WHERE service_id = ? AND device_id = ?`,
		service, device).Scan(&earlier); err != nil {
		return err
	}
	born, ok := ids.Time(service)
	if !ok {
		born = time.UnixMilli(0)
	}
	sum := sha256.Sum256([]byte(service + "\x00" + device + "\x00" + strconv.FormatInt(earlier, 10)))
	id, err := ids.NewFrom(ids.ServiceIdentity, born, bytes.NewReader(sum[:]))
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `INSERT INTO ip_allocations VALUES (?, ?, NULL, NULL, ?) ON CONFLICT (network_id, host_number)
		DO UPDATE SET reuse_after_ms = excluded.reuse_after_ms`, c.net.id, hosts[0], heldForBridge); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT INTO service_identities (id, network_id, service_id, device_id, name, host_number,
		created_ms) VALUES (?, ?, ?, ?, ?, ?, ?)`, id, c.net.id, service, device, name, hosts[0], c.now)
}

// endServiceIdentities ends the identities that match the condition: the address of each is held until the end of its
// last certificate (plan 61 §5).
func (c *changeSet) endServiceIdentities(ctx context.Context, cond string, args ...any) error {
	// S-436 (SR-2026-12-19): a certificate of an identity has the operational lifetime of the profile of its host (a
	// node can issue one before it sees the end), and the issue log has the certificates already issued: the hold is
	// the later of the two ends, plus the clock tolerance.
	var budget, notAfter int64
	if err := c.tx.QueryRowContext(ctx, `SELECT coalesce(max(coalesce(p.outage_budget_ms, ?1)), ?1),
			coalesce((SELECT max(ic.not_after_ms) FROM issued_certs ic WHERE ic.subject_id IN (SELECT id
				FROM service_identities WHERE removed_ms IS NULL AND `+cond+`)), 0)
		FROM devices d LEFT JOIN profiles p ON p.id = d.owner_profile_id WHERE d.id IN (SELECT device_id
			FROM service_identities WHERE removed_ms IS NULL AND `+cond+`)`,
		append(append([]any{pki.DefaultOutageBudget.Milliseconds()}, args...), args...)...).Scan(&budget,
		&notAfter); err != nil {
		return err
	}
	certEnd := max(c.now+pki.OperationalLifetime(time.Duration(budget)*time.Millisecond).Milliseconds(), notAfter) +
		pki.ClockTolerance.Milliseconds()
	if err := c.exec(ctx, `UPDATE ip_allocations SET reuse_after_ms = ? WHERE network_id = ? AND device_id IS NULL
		AND node_id IS NULL AND host_number IN (SELECT host_number FROM service_identities WHERE removed_ms IS NULL
			AND `+cond+`)`, append([]any{certEnd, c.net.id}, args...)...); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE service_identities SET removed_ms = ? WHERE removed_ms IS NULL AND `+cond,
		append([]any{c.now}, args...)...)
}

// removeService removes a service with its identities and its names (plan 61 §4.1; risk class low, as the revocation
// of a device). The row stays while the addresses are held.
func (c *changeSet) removeService(ctx context.Context, o *raftv1.RemoveService) error {
	if err := c.require(rolesAdmin, "RemoveService"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM services WHERE id = ? AND network_id = ? AND state <> 'removed'`,
		o.GetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("RemoveService: no service %s", o.GetId())
	}
	if err := c.endServiceIdentities(ctx, `service_id = ?`, o.GetId()); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM service_names WHERE service_id = ?`, o.GetId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE services SET state = 'removed', removed_ms = ? WHERE id = ?`, c.now, o.GetId())
}

// serviceBefore returns a service of an admin as a PutService (for the undo); nil when it does not exist or is
// removed.
func serviceBefore(ctx context.Context, q querier, id string) (*raftv1.PutService, error) {
	o := &raftv1.PutService{Id: id}
	var ports string
	err := q.QueryRowContext(ctx, `SELECT name, ports, identity, identity_strict FROM services WHERE id = ?
		AND source = 'admin' AND state <> 'removed'`, id).Scan(&o.Name, &ports, &o.Identity, &o.IdentityStrict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, p := range splitLines(ports) {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return nil, err
		}
		o.Ports = append(o.Ports, uint32(n))
	}
	if o.HostIds, err = column(ctx, q, `SELECT device_id FROM service_identities WHERE service_id = ?
		AND removed_ms IS NULL ORDER BY device_id`, id); err != nil {
		return nil, err
	}
	if o.Groups, err = column(ctx, q, `SELECT group_id FROM service_groups WHERE service_id = ? ORDER BY group_id`,
		id); err != nil {
		return nil, err
	}
	o.ZoneNames, err = column(ctx, q, `SELECT name FROM service_names WHERE service_id = ? ORDER BY name`, id)
	return o, err
}

// The names of the services (plan 61 §6): the device names of the identities (<service>.<device>[.<login>], below
// the name of the host) and the names directly in the zone. An identity owns the names below it; a name of one
// label directly in the zone too (as a name of a Kubernetes Service).
const (
	qServiceIdentityNames = `SELECT 1 FROM service_identities WHERE network_id = ?1 AND removed_ms IS NULL
		AND (name = ?2 OR ?2 LIKE '%.' || name OR (?3 AND name LIKE '%.' || ?2))`
	qServiceZoneNames = `SELECT 1 FROM service_names WHERE network_id = ?1 AND service_id <> ?4
		AND (name = ?2 OR (instr(name, '.') = 0 AND ?2 LIKE '%.' || name) OR (?3 AND name LIKE '%.' || ?2))`
)

// serviceNameTaken reports whether a name of a service is the name, above it, or (with subtree) below it. self is a
// service whose names in the zone do not count.
func serviceNameTaken(ctx context.Context, q querier, networkID, name, self string, subtree bool) (bool, error) {
	for _, x := range []struct {
		query string
		args  []any
	}{{qServiceIdentityNames, []any{networkID, name, subtree}}, {qServiceZoneNames, []any{networkID, name, subtree, self}}} {
		var one int
		err := q.QueryRowContext(ctx, x.query, x.args...).Scan(&one)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, sql.ErrNoRows):
			return false, err
		}
	}
	return false, nil
}

// serviceIdentityNameTaken reports whether the device name of a new identity is not free: a name of a service, a
// record, or a name of a Kubernetes Service is at or below it. The name is below its host, which owns its subtree:
// no other kind of name can be there.
func serviceIdentityNameTaken(ctx context.Context, q querier, networkID, name string) (bool, error) {
	if taken, err := serviceNameTaken(ctx, q, networkID, name, "", true); err != nil || taken {
		return taken, err
	}
	for _, query := range []string{
		`SELECT 1 FROM dns_records WHERE network_id = ?1 AND (name = ?2 OR name LIKE '%.' || ?2)`,
		`SELECT 1 FROM k8s_names WHERE network_id = ?1 AND (name = ?2 OR name LIKE '%.' || ?2)`,
	} {
		var one int
		err := q.QueryRowContext(ctx, query, networkID, name).Scan(&one)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, sql.ErrNoRows):
			return false, err
		}
	}
	return false, nil
}

// serviceZoneNameFree checks a name of a service directly in the zone (plan 61 §4.1): a literal name, not at or below
// a host, a login, a cluster label or another owner, and no wildcard covers it. A name of one label owns the names
// below it.
func (c *changeSet) serviceZoneNameFree(ctx context.Context, op, name, self string) error {
	if !validZone(name) {
		return reject("%s: zone name %q (labels of a-z, 0-9 and '-', relative to the zone)", op, name)
	}
	single := !strings.Contains(name, ".")
	top := name[strings.LastIndexByte(name, '.')+1:]
	what := "the zone name of a service"
	if err := hostNameFree(ctx, c.tx, c.net.id, nameService, top, "", true); err != nil {
		return reject("%s: %s %s is at or below a host or a login", op, what, name)
	}
	if single {
		if err := k8sLabelFree(ctx, c.tx, c.net.id, what, name); err != nil {
			return err
		}
	} else if err := k8sRecordLabelFree(ctx, c.tx, c.net.id, what, top); err != nil {
		return err
	}
	for _, query := range []string{
		`SELECT 1 FROM dns_records WHERE network_id = ?1 AND (name = ?2 OR (?3 AND name LIKE '%.' || ?2))`,
		`SELECT 1 FROM k8s_names WHERE network_id = ?1 AND (name = ?2 OR (?3 AND name LIKE '%.' || ?2))`,
		`SELECT 1 FROM k8s_proxies WHERE network_id = ?1 AND (name = ?2 OR (?3 AND name LIKE '%.' || ?2))`,
	} {
		if taken, err := c.exists(ctx, query, c.net.id, name, single); err != nil {
			return err
		} else if taken {
			return reject("%s: the name %s is not free", op, name)
		}
	}
	if taken, err := serviceNameTaken(ctx, c.tx, c.net.id, name, self, single); err != nil {
		return err
	} else if taken {
		return reject("%s: the name %s is not free", op, name)
	}
	if over, err := wildcardOver(ctx, c.tx, c.net.id, name, "", false, single); err != nil {
		return err
	} else if over {
		return reject("%s: the name %s is the parent of a wildcard name, or below it", op, name)
	}
	return nil
}

// qServiceGroups are the groups of the services and of the offers of a network (plan 61 §7.1): destination-only.
const qServiceGroups = `SELECT g.group_id FROM service_groups g JOIN services s ON s.id = g.service_id
		WHERE s.network_id = ?1 AND s.state <> 'removed'
	UNION SELECT group_id FROM service_offer_groups WHERE network_id = ?1`

// checkServices checks the rules of the services after a change set (plan 61 §7.1): a group of a service or of an
// offer is destination-only: no user, device, node, profile or IdP has it, and no policy rule has it as a source. A
// network without services and offers has nothing to check.
func checkServices(ctx context.Context, a *apply, networkID string) error {
	var name string
	err := a.tx.QueryRowContext(ctx, `WITH svc(group_id) AS (`+qServiceGroups+`)
		SELECT g.name FROM groups g JOIN svc ON svc.group_id = g.id WHERE g.idp_id IS NOT NULL
			OR EXISTS (SELECT 1 FROM user_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM rule_memberships x WHERE x.group_id = g.id AND x.state <> 'rejected')
			OR EXISTS (SELECT 1 FROM node_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM profile_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM device_groups x JOIN devices d ON d.id = x.device_id WHERE x.group_id = g.id
				AND d.state <> 'revoked')
		ORDER BY g.name LIMIT 1`, networkID).Scan(&name)
	switch {
	case err == nil:
		return reject("the group %s is a group of a service of a device: only service identities have it (not a "+
			"user, a device, a node, a profile or an IdP)", name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	groups, err := column(ctx, a.tx, `SELECT name FROM groups WHERE id IN (`+qServiceGroups+`)`, networkID)
	if err != nil || len(groups) == 0 {
		return err
	}
	var text string
	if err := a.tx.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, networkID).Scan(&text); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	p, err := policy.Parse(text)
	if err != nil {
		return nil // the policy check of the change reports it; an older policy is not checked again
	}
	for _, r := range p.Rules {
		for _, s := range r.From {
			if s.Kind == policy.KindGroup && slices.Contains(groups, s.Name) {
				return reject("policy line %d: the group %s of a service is a source (its groups are destination-only)",
					r.Line, s.Name)
			}
		}
	}
	return nil
}

// notServiceHost refuses a change of the name of a device that hosts a service (plan 61 §6): the owner removes the
// services first.
func (c *changeSet) notServiceHost(ctx context.Context, op, device string) error {
	if ok, err := c.exists(ctx, `SELECT 1 FROM service_identities WHERE device_id = ? AND removed_ms IS NULL`,
		device); err != nil {
		return err
	} else if ok {
		return reject("%s: the device %s hosts a service (remove the services of the device first)", op, device)
	}
	return nil
}

// applyRecordServiceKeys records the keys of a service identity (plan 61 §5): the host signed them with its device key;
// a server node alone can not set them (A6). Version 2 (plan 71 §3) also has the signing key of the identity of the
// caller; version 1 removes it, thus an older agent keeps no old signing key. The time is newer than the last statement and inside the clock
// window. The certificates of the identity from before the record of a new key go into the blocklist (as S-415).
func applyRecordServiceKeys(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordServiceKeys{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordServiceKeys")
	}
	k := &signv1.ServiceKeys{}
	if err := proto.Unmarshal(p.GetKeys().GetBody(), k); err != nil {
		return reject("malformed service keys")
	}
	signed := k.GetVersion() == 2
	if signed {
		if signed, err = gateOpen(ctx, a, FeatureServiceIdentitySigned); err != nil {
			return err
		}
	}
	var signing []byte // nil: no signing key
	if signed && len(k.GetSigningPubkey()) != 0 {
		signing = k.GetSigningPubkey()
	}
	switch {
	case k.GetVersion() != 1 && !signed || k.GetNetworkId() != net.id:
		return reject("service keys: version %d, network %q", k.GetVersion(), k.GetNetworkId())
	case len(k.GetNebulaPubkey()) != 32 || bytes.Equal(k.GetNebulaPubkey(), make([]byte, 32)):
		return reject("service keys: need an X25519 Nebula key")
	case signing != nil && (len(signing) != ed25519.PublicKeySize || bytes.Equal(signing, make([]byte, 32))):
		return reject("service keys: the signing key is not an Ed25519 key")
	}
	var device string
	var last int64
	var oldNebula, oldSigning []byte
	err = a.tx.QueryRowContext(ctx, `SELECT device_id, keys_ms, nebula_pubkey, signing_pubkey FROM service_identities WHERE id = ? AND network_id = ?
		AND removed_ms IS NULL`, k.GetIdentityId(), net.id).Scan(&device, &last, &oldNebula, &oldSigning)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("service keys: no service identity %q", k.GetIdentityId())
	} else if err != nil {
		return err
	}
	if device != k.GetDeviceId() {
		return reject("service keys: %s is not the host of %s", k.GetDeviceId(), k.GetIdentityId())
	}
	var raw []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT signing_pubkey FROM devices WHERE id = ? AND state = 'active'`,
		device).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
		return reject("service keys: the host %s is not active", device)
	} else if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeServiceKeys, p.GetKeys(), sign.DeviceKey(raw)); err != nil {
		return reject("service keys: signature: %v", err)
	}
	now := max(a.env.GetSubmittedMs(), a.hwm)
	switch {
	case k.GetTimeMs() <= last:
		return reject("service keys: older than the current key")
	case abs(k.GetTimeMs()-now) > maxClockSkewMs:
		return reject("service keys: the time is outside the permitted clock difference")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM devices WHERE nebula_pubkey = ?1)
		+ (SELECT count(*) FROM nodes WHERE nebula_pubkey = ?1)
		+ (SELECT count(*) FROM wireguard_bridges WHERE nebula_pubkey = ?1)
		+ (SELECT count(*) FROM service_identities WHERE nebula_pubkey = ?1 AND id <> ?2)`, k.GetNebulaPubkey(),
		k.GetIdentityId()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("service keys: the key is in use")
	}
	if signing != nil {
		if err := checkServiceSigningKey(ctx, a, k, oldNebula, oldSigning); err != nil {
			return err
		}
	}
	keyMs := (now/1000 + 1) * 1000 // whole seconds, as NotBefore; at least one second after the record before
	_, err = a.tx.ExecContext(ctx, `UPDATE service_identities SET nebula_pubkey = ?1, keys_ms = ?2,
		nebula_key_ms = CASE WHEN nebula_pubkey IS ?1 THEN nebula_key_ms ELSE max(?3, nebula_key_ms + 1000) END,
		signing_pubkey = ?5 WHERE id = ?4`, k.GetNebulaPubkey(), k.GetTimeMs(), keyMs, k.GetIdentityId(), signing)
	return err
}

// checkServiceSigningKey refuses a signing key that a device, a server node or another identity has (hygiene: the
// purpose is the control, plan 71 §3), and an old signing key with a new Nebula key.
func checkServiceSigningKey(ctx context.Context, a *apply, k *signv1.ServiceKeys, oldNebula, oldSigning []byte) error {
	key := k.GetSigningPubkey()
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM devices WHERE signing_pubkey = ?1)
		+ (SELECT count(*) FROM nodes WHERE api_pubkey = ?1)
		+ (SELECT count(*) FROM service_identities WHERE signing_pubkey = ?1 AND id <> ?2)`, key,
		k.GetIdentityId()).Scan(&n); err != nil {
		return err
	}
	switch {
	case n != 0:
		return reject("service keys: the signing key is in use")
	case bytes.Equal(key, oldSigning) && !bytes.Equal(k.GetNebulaPubkey(), oldNebula):
		return reject("service keys: a new Nebula key needs a new signing key")
	}
	return nil
}

// serviceIdentityGroups reports whether a service identity of the device has the groups (sorted): the groups of its
// service and mg:device-service (the issue log, plan 61 §5).
func serviceIdentityGroups(ctx context.Context, q querier, device string, groups []string) (bool, error) {
	services, err := column(ctx, q, `SELECT DISTINCT service_id FROM service_identities WHERE device_id = ?
		AND removed_ms IS NULL ORDER BY 1`, device)
	if err != nil {
		return false, err
	}
	for _, s := range services {
		g, err := column(ctx, q, `SELECT g.name FROM service_groups sg JOIN groups g ON g.id = sg.group_id
			WHERE sg.service_id = ? AND g.deleted_ms IS NULL`, s)
		if err != nil {
			return false, err
		}
		g = append(g, policy.GroupDeviceService)
		slices.Sort(g)
		if slices.Equal(g, groups) {
			return true, nil
		}
	}
	return false, nil
}

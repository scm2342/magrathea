package fsm

// The workload classes of dark services (release 0.58, plan 73 §2 and §12, ADR-0102): a class is a principal that
// makes devices without a person, as a Kubernetes cluster. Its instances are devices of its profile. Its name is a
// reserved label of the zone. Its groups are destination-only, and its profile has only its instances, with strict
// outbound. Its tokens are in their own table: the device enrollment never reads it (DR-4).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The limits of a class and its tokens (plan 73 §12).
const (
	maxWorkloadInstances    = 1000
	defWorkloadTokenLife    = 24 * time.Hour
	maxWorkloadTokenLife    = 30 * 24 * time.Hour
	maxWorkloadTokenUses    = 1000
	workloadStateActive     = "active"
	workloadStateSuspend    = "suspended"
	workloadKeepFieldMin    = 4
	workloadKeepFieldMax    = 10
	qWorkloadLabel          = `SELECT 1 FROM workload_classes WHERE network_id = ? AND name = ?`
	qUnrevokedWorkloadToken = `SELECT 1 FROM workload_tokens WHERE id = ? AND revoked_ms IS NULL
		AND class_id IN (SELECT id FROM workload_classes WHERE network_id = ?)`
)

// qWorkloadGroups are the groups of the profiles of the classes of a network.
const qWorkloadGroups = `SELECT pg.group_id FROM profile_groups pg JOIN workload_classes w ON w.profile_id = pg.profile_id
	WHERE w.network_id = ?1`

// workloadClassRow is a class object.
type workloadClassRow struct {
	id, name, profile, state string
	identity, strict         bool
}

func loadWorkloadClass(ctx context.Context, q querier, networkID, id string) (*workloadClassRow, error) {
	w := &workloadClassRow{id: id}
	err := q.QueryRowContext(ctx, `SELECT name, profile_id, state, identity, `+workloadStrictColumn("identity_strict")+`
		FROM workload_classes WHERE id = ? AND network_id = ?`, id, networkID).Scan(&w.name, &w.profile, &w.state,
		&w.identity, &w.strict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return w, err
}

// putWorkloadClass is operation 119 (critical): an owner or admin makes or changes a class.
func (c *changeSet) putWorkloadClass(ctx context.Context, o *raftv1.PutWorkloadClass) error {
	if err := c.require(rolesAdmin, "PutWorkloadClass"); err != nil {
		return err
	}
	if !ids.Valid(ids.WorkloadClass, o.GetId()) {
		return reject("PutWorkloadClass: class ID %q", o.GetId())
	}
	old, err := loadWorkloadClass(ctx, c.tx, c.net.id, o.GetId())
	if err != nil {
		return err
	}
	if len(o.GetKeep()) > 0 {
		if old == nil {
			return reject("PutWorkloadClass: keep needs an existing class")
		}
		state, err := WorkloadClassOf(ctx, c.tx, o.GetId())
		if err != nil {
			return err
		}
		if o, err = workloadKeep(o, state); err != nil {
			return err
		}
	}
	if err := c.checkWorkloadClass(ctx, o, old); err != nil {
		return err
	}
	if old != nil { // DR-10: not below the current number of instances
		var n uint32
		if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM workload_instances WHERE class_id = ?`, o.GetId()).
			Scan(&n); err != nil {
			return err
		}
		if o.GetMaxInstances() < n {
			return reject("PutWorkloadClass: the class has %d instances, more than the maximum %d", n, o.GetMaxInstances())
		}
	}
	if o.GetIdentity() && (old == nil || !old.identity) { // S-627: as a service with the identity (S-525)
		c.extraWarnings = append(c.extraWarnings, "the workload class "+o.GetName()+" gives the identity of the "+
			"caller to its application: "+fmt.Sprintf(identityReview, "each instance", "the groups of the class"))
	}
	if o.GetIdentityStrict() { // plan 77 §4.6
		if !o.GetIdentity() {
			return reject("PutWorkloadClass: identity: strict needs the option identity")
		}
		if err := c.checkStrictGate(ctx, "PutWorkloadClass"); err != nil {
			return err
		}
		if old == nil || !old.strict {
			c.extraWarnings = append(c.extraWarnings, "the workload class "+o.GetName()+": "+strictWarning)
		}
	}
	life := o.GetTokenLifetimeMs()
	if life == 0 {
		life = defWorkloadTokenLife.Milliseconds()
	}
	var cluster any
	if o.GetK8SClusterId() != "" {
		cluster = o.GetK8SClusterId()
	}
	if old == nil {
		if err := c.exec(ctx, `INSERT INTO workload_classes (id, network_id, name, profile_id, max_instances,
			token_lifetime_ms, identity, state, k8s_cluster_id, k8s_namespace, k8s_service_account,
			k8s_service_account_uid, created_ms, updated_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
			o.GetId(), c.net.id, o.GetName(), o.GetProfileId(), o.GetMaxInstances(), life, o.GetIdentity(), cluster,
			o.GetK8SNamespace(), o.GetK8SServiceAccount(), o.GetK8SServiceAccountUid(), c.now, c.now); err != nil {
			return err
		}
	} else if err := c.exec(ctx, `UPDATE workload_classes SET max_instances = ?, token_lifetime_ms = ?, identity = ?,
		k8s_cluster_id = ?, k8s_namespace = ?, k8s_service_account = ?, k8s_service_account_uid = ?, updated_ms = ?
		WHERE id = ?`, o.GetMaxInstances(), life, o.GetIdentity(), cluster, o.GetK8SNamespace(),
		o.GetK8SServiceAccount(), o.GetK8SServiceAccountUid(), c.now, o.GetId()); err != nil {
		return err
	}
	// Plan 77 §4.6: the column only when it is set or was set (a node before the gate never writes it; the
	// check above needs the gate for a value).
	if o.GetIdentityStrict() || (old != nil && old.strict) {
		return c.exec(ctx, `UPDATE workload_classes SET identity_strict = ? WHERE id = ?`, o.GetIdentityStrict(),
			o.GetId())
	}
	return nil
}

// checkWorkloadClass checks the fields of a PutWorkloadClass (plan 73 §12).
func (c *changeSet) checkWorkloadClass(ctx context.Context, o *raftv1.PutWorkloadClass, old *workloadClassRow) error {
	life := time.Duration(o.GetTokenLifetimeMs()) * time.Millisecond
	switch {
	case old != nil && old.name != o.GetName():
		return reject("PutWorkloadClass: the name of a class does not change (%s)", old.name)
	case old != nil && old.profile != o.GetProfileId():
		return reject("PutWorkloadClass: the profile of a class does not change")
	case !validName(o.GetName()):
		return reject("PutWorkloadClass: the name %q is not a DNS label", o.GetName())
	case o.GetName() == "any":
		return reject("PutWorkloadClass: the name any is reserved")
	case o.GetMaxInstances() < 1 || o.GetMaxInstances() > maxWorkloadInstances:
		return reject("PutWorkloadClass: at most 1 to %d instances", maxWorkloadInstances)
	case life < 0 || life > maxWorkloadTokenLife:
		return reject("PutWorkloadClass: the token lifetime is at most %s", maxWorkloadTokenLife)
	}
	if err := c.checkWorkloadK8s(ctx, o); err != nil {
		return err
	}
	if old != nil {
		return nil
	}
	if err := c.checkZoneLabel(ctx, "PutWorkloadClass", o.GetName()); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "profile", o.GetProfileId(), qProfile); err != nil {
		return prefixed("PutWorkloadClass", err)
	}
	for _, q := range []string{`SELECT 1 FROM workload_classes WHERE profile_id = ?`,
		`SELECT 1 FROM k8s_clusters WHERE profile_id = ?`} {
		if used, err := c.exists(ctx, q, o.GetProfileId()); err != nil {
			return err
		} else if used {
			return reject("PutWorkloadClass: the profile is the profile of another class or of a Kubernetes cluster")
		}
	}
	return nil
}

// checkWorkloadK8s checks the binding to a Kubernetes ServiceAccount (DR-9): all four fields or none; the cluster
// exists; not the namespace of its proxies and not the ServiceAccount of its operator.
func (c *changeSet) checkWorkloadK8s(ctx context.Context, o *raftv1.PutWorkloadClass) error {
	f := []string{o.GetK8SClusterId(), o.GetK8SNamespace(), o.GetK8SServiceAccount(), o.GetK8SServiceAccountUid()}
	if slices.Equal(f, make([]string, 4)) {
		return nil
	}
	if slices.Contains(f, "") {
		return reject("PutWorkloadClass: the Kubernetes binding needs the cluster, the namespace, the ServiceAccount " +
			"and its UID")
	}
	switch {
	case !validName(o.GetK8SNamespace()):
		return reject("PutWorkloadClass: the namespace %q is not a DNS label", o.GetK8SNamespace())
	case !validName(o.GetK8SServiceAccount()):
		return reject("PutWorkloadClass: the ServiceAccount %q is not a DNS label", o.GetK8SServiceAccount())
	case !validUID(o.GetK8SServiceAccountUid()):
		return reject("PutWorkloadClass: the UID of the ServiceAccount %q", o.GetK8SServiceAccountUid())
	}
	var proxyNS, operator string
	err := c.tx.QueryRowContext(ctx, `SELECT proxy_namespace, operator FROM k8s_clusters WHERE id = ? AND network_id = ?`,
		o.GetK8SClusterId(), c.net.id).Scan(&proxyNS, &operator)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("PutWorkloadClass: no Kubernetes cluster %q", o.GetK8SClusterId())
	case err != nil:
		return err
	case o.GetK8SNamespace() == proxyNS:
		return reject("PutWorkloadClass: the namespace %s is the namespace of the proxies of the cluster", proxyNS)
	case o.GetK8SNamespace()+"/"+o.GetK8SServiceAccount() == operator:
		return reject("PutWorkloadClass: the ServiceAccount %s is the operator of the cluster", operator)
	}
	return nil
}

// removeWorkloadClass is operation 120 (critical): an owner or admin removes a class. Its instances are revoked, and
// its tokens go. The profile and the groups stay.
func (c *changeSet) removeWorkloadClass(ctx context.Context, o *raftv1.RemoveWorkloadClass) error {
	if err := c.require(rolesAdmin, "RemoveWorkloadClass"); err != nil {
		return err
	}
	w, err := loadWorkloadClass(ctx, c.tx, c.net.id, o.GetClassId())
	if err != nil {
		return err
	}
	if w == nil {
		return reject("RemoveWorkloadClass: no class %q", o.GetClassId())
	}
	devices, err := column(ctx, c.tx, `SELECT id FROM devices WHERE owner_profile_id = ? AND state <> 'revoked'
		ORDER BY id`, w.profile)
	if err != nil {
		return err
	}
	names, err := column(ctx, c.tx, `SELECT name FROM devices WHERE owner_profile_id = ? AND state <> 'revoked'
		ORDER BY name`, w.profile)
	if err != nil {
		return err
	}
	if len(names) > 0 { // plan 73 DR-15: the review says what the removal revokes
		const shown = 20
		list := strings.Join(names[:min(len(names), shown)], ", ")
		if len(names) > shown {
			list += fmt.Sprintf(" and %d more", len(names)-shown)
		}
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the removal of the workload class %s revokes its %d "+
			"instances: %s", w.name, len(names), list))
	}
	for _, d := range devices {
		if err := revokeDeviceRows(ctx, c.tx, d, c.now); err != nil {
			return err
		}
	}
	return c.exec(ctx, `DELETE FROM workload_classes WHERE id = ?`, w.id)
}

// setWorkloadClassState is operation 123: suspended (low) or active again (high).
func (c *changeSet) setWorkloadClassState(ctx context.Context, o *raftv1.SetWorkloadClassState) error {
	if err := c.require(rolesAdmin, "SetWorkloadClassState"); err != nil {
		return err
	}
	if o.GetState() != workloadStateActive && o.GetState() != workloadStateSuspend {
		return reject("SetWorkloadClassState: the state %q (active or suspended)", o.GetState())
	}
	w, err := loadWorkloadClass(ctx, c.tx, c.net.id, o.GetClassId())
	if err != nil {
		return err
	}
	if w == nil {
		return reject("SetWorkloadClassState: no class %q", o.GetClassId())
	}
	if o.GetState() == workloadStateSuspend && w.state != workloadStateSuspend {
		if err := c.suspendWarning(ctx, w); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE workload_classes SET state = ?, updated_ms = ? WHERE id = ?`, o.GetState(), c.now, w.id)
}

// createWorkloadToken is operation 121: a token of a class (plan 73 §3, §12).
func (c *changeSet) createWorkloadToken(ctx context.Context, o *raftv1.CreateWorkloadToken) error {
	if err := c.require(rolesAdmin, "CreateWorkloadToken"); err != nil {
		return err
	}
	var life int64
	err := c.tx.QueryRowContext(ctx, `SELECT token_lifetime_ms FROM workload_classes WHERE id = ? AND network_id = ?`,
		o.GetClassId(), c.net.id).Scan(&life)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("CreateWorkloadToken: no class %q", o.GetClassId())
	case err != nil:
		return err
	case !ids.Valid(ids.WorkloadToken, o.GetId()):
		return reject("CreateWorkloadToken: token ID %q", o.GetId())
	case len(o.GetHash()) != 32:
		return reject("CreateWorkloadToken: the hash has %d bytes, want 32", len(o.GetHash()))
	case len(o.GetProofPubkey()) != 32:
		return reject("CreateWorkloadToken: the proof key has %d bytes, want 32 (the Ed25519 key from the token value)",
			len(o.GetProofPubkey()))
	case o.GetMaxUses() < 1 || o.GetMaxUses() > maxWorkloadTokenUses:
		return reject("CreateWorkloadToken: 1 to %d uses", maxWorkloadTokenUses)
	case o.GetExpiresMs() <= c.now:
		return reject("CreateWorkloadToken: the token expires before time_ms")
	case o.GetExpiresMs()-c.now > life+maxClockSkewMs: // the client sets the end with its clock
		return reject("CreateWorkloadToken: the token lifetime of the class is %s", time.Duration(life)*time.Millisecond)
	case o.GetInstance() != "" && !validName(o.GetInstance()):
		return reject("CreateWorkloadToken: the instance %q is not a DNS label", o.GetInstance())
	}
	// A device token with the same hash would make the value valid for both enrollments.
	if used, err := c.exists(ctx, `SELECT 1 FROM tokens WHERE hash = ?`, o.GetHash()); err != nil {
		return err
	} else if used {
		return reject("CreateWorkloadToken: the hash is the hash of a join token")
	}
	// S-633: a token with the name of an instance that exists gives that instance new keys (as replaces_device_id).
	if o.GetInstance() != "" {
		if taken, err := c.exists(ctx, `SELECT 1 FROM workload_instances WHERE class_id = ? AND name = ?`,
			o.GetClassId(), o.GetInstance()); err != nil {
			return err
		} else if taken {
			c.extraRisk = max(c.extraRisk, RiskHigh)
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("The instance %s exists: an enrollment with this "+
				"token gives it new keys, and its old keys end (each use of the token, again). The holder of the token "+
				"takes the name, the address and the groups of the instance.", o.GetInstance()))
		}
	}
	return c.exec(ctx, `INSERT INTO workload_tokens (id, class_id, hash, proof_pubkey, instance, max_uses, uses,
		expires_ms, created_by, created_ms) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`, o.GetId(), o.GetClassId(),
		o.GetHash(), o.GetProofPubkey(), o.GetInstance(), o.GetMaxUses(), o.GetExpiresMs(), c.author, c.now)
}

// revokeWorkloadToken is operation 122 (low).
func (c *changeSet) revokeWorkloadToken(ctx context.Context, o *raftv1.RevokeWorkloadToken) error {
	if err := c.require(rolesAdmin, "RevokeWorkloadToken"); err != nil {
		return err
	}
	if used, err := c.exists(ctx, qUnrevokedWorkloadToken, o.GetTokenId(), c.net.id); err != nil {
		return err
	} else if !used {
		return reject("RevokeWorkloadToken: no token %q that is not revoked", o.GetTokenId())
	}
	return c.exec(ctx, `UPDATE workload_tokens SET revoked_ms = ? WHERE id = ?`, c.now, o.GetTokenId())
}

// checkWorkload checks the rules of the classes after a change set (plan 73 §12): the profile of a class has only
// its instances, with strict outbound, and its groups are destination-only. A network without a class has nothing to
// check.
func checkWorkload(ctx context.Context, a *apply, networkID string) error {
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM workload_classes WHERE network_id = ?`,
		networkID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	var name string
	err := a.tx.QueryRowContext(ctx, `SELECT w.name FROM workload_classes w JOIN profiles p ON p.id = w.profile_id
		WHERE w.network_id = ? AND (p.deleted_ms IS NOT NULL OR p.strict_outbound = 0 OR p.lighthouse = 1 OR p.relay = 1
			OR p.gateway = 1
			OR EXISTS (SELECT 1 FROM tokens t WHERE t.profile_id = p.id AND t.revoked_ms IS NULL)
			OR EXISTS (SELECT 1 FROM devices d WHERE d.owner_profile_id = p.id AND d.state <> 'revoked'
				AND d.id NOT IN (SELECT i.device_id FROM workload_instances i WHERE i.class_id = w.id))
			OR EXISTS (SELECT 1 FROM device_groups x JOIN workload_instances i ON i.device_id = x.device_id
				WHERE i.class_id = w.id))
		ORDER BY w.name LIMIT 1`, networkID).Scan(&name)
	switch {
	case err == nil:
		return reject("the profile of the workload class %s must stay: strict outbound, no lighthouse, relay or "+
			"gateway, no join token, and no device that is not an instance of the class, "+
			"and no device group of an instance", name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	err = a.tx.QueryRowContext(ctx, `WITH wl(group_id) AS (`+qWorkloadGroups+`)
		SELECT g.name FROM groups g JOIN wl ON wl.group_id = g.id WHERE g.idp_id IS NOT NULL
			OR EXISTS (SELECT 1 FROM user_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM rule_memberships x WHERE x.group_id = g.id AND x.state <> 'rejected')
			OR EXISTS (SELECT 1 FROM node_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM profile_groups x WHERE x.group_id = g.id
				AND x.profile_id NOT IN (SELECT profile_id FROM workload_classes WHERE network_id = ?1))
			OR EXISTS (SELECT 1 FROM device_groups x JOIN devices d ON d.id = x.device_id WHERE x.group_id = g.id
				AND d.state <> 'revoked' AND (d.owner_profile_id IS NULL
					OR d.owner_profile_id NOT IN (SELECT profile_id FROM workload_classes WHERE network_id = ?1)))
		ORDER BY g.name LIMIT 1`, networkID).Scan(&name)
	switch {
	case err == nil:
		return reject("the group %s is a group of a workload class: only its instances have it (not a user, another "+
			"device, a node, another profile or an IdP)", name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return checkDestinationOnly(ctx, a, networkID, qWorkloadGroups, "a workload class")
}

// workloadKeep returns the change o with the fields of o.keep from the class in the state (as k8sKeep, S-345): only
// the fields 4 to 10, each once, and each empty in o.
func workloadKeep(o, state *raftv1.PutWorkloadClass) (*raftv1.PutWorkloadClass, error) {
	out := proto.Clone(o).(*raftv1.PutWorkloadClass)
	out.Keep = nil
	src, dst := state.ProtoReflect(), out.ProtoReflect()
	fields := dst.Descriptor().Fields()
	seen := map[string]bool{}
	for _, name := range o.GetKeep() {
		fd := fields.ByName(protoreflect.Name(name))
		switch {
		case fd == nil || fd.Number() < workloadKeepFieldMin || fd.Number() > workloadKeepFieldMax:
			return nil, reject("PutWorkloadClass: keep %q is not a field of the class (max_instances to "+
				"k8s_service_account_uid)", name)
		case seen[name]:
			return nil, reject("PutWorkloadClass: keep %q twice", name)
		case dst.Has(fd):
			return nil, reject("PutWorkloadClass: keep %q and a value of it", name)
		}
		seen[name] = true
		if src.Has(fd) {
			dst.Set(fd, src.Get(fd))
		}
	}
	return out, nil
}

// WorkloadClassOf returns the class as the PutWorkloadClass that makes it (the undo, the show and the export), or nil
// when there is no class with the ID. The default token lifetime stays empty.
func WorkloadClassOf(ctx context.Context, q querier, id string) (*raftv1.PutWorkloadClass, error) {
	w := &raftv1.PutWorkloadClass{Id: id}
	var cluster sql.NullString
	var identity int
	err := q.QueryRowContext(ctx, `SELECT name, profile_id, max_instances, token_lifetime_ms, identity, k8s_cluster_id,
		k8s_namespace, k8s_service_account, k8s_service_account_uid, `+workloadStrictColumn("identity_strict")+`
		FROM workload_classes WHERE id = ?`, id).Scan(
		&w.Name, &w.ProfileId, &w.MaxInstances, &w.TokenLifetimeMs, &identity, &cluster, &w.K8SNamespace,
		&w.K8SServiceAccount, &w.K8SServiceAccountUid, &w.IdentityStrict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if w.TokenLifetimeMs == defWorkloadTokenLife.Milliseconds() {
		w.TokenLifetimeMs = 0
	}
	w.Identity, w.K8SClusterId = identity == 1, cluster.String
	return w, nil
}

// workloadMemoryGrace is the time after the end of the certificate of an instance with its keys only in memory, in
// addition to the outage budget of the profile of the class, before the step removes the instance (plan 73 DR-1,
// S-648): the record of a renewal on a node without quorum can come that late.
const workloadMemoryGrace = time.Hour

// workloadExpiry is the part of DEVICE_EXPIRY_STEP for the instances of the classes (plan 73 DR-1, question 631): an
// instance whose operational certificate ended without a renewal is revoked, and it leaves its class. Keys only in
// memory: the outage budget of the profile plus one hour after the end of the certificate. A key directory: after one more lifetime of the certificate
// (the instance can renew with its key after an outage). An instance without a certificate counts from its
// enrollment, with the lifetime of one day.
func workloadExpiry(ctx context.Context, a *apply, net *network, now int64) error {
	ended, err := column(ctx, a.tx, `SELECT r.device_id FROM (`+workloadRemovalSQL+`) r
		JOIN workload_classes w ON w.id = r.class_id
		WHERE w.network_id = ?1 AND r.remove_ms <= ?4
		ORDER BY r.device_id`, net.id, (24 * time.Hour).Milliseconds(), workloadMemoryGrace.Milliseconds(), now)
	if err != nil {
		return err
	}
	for _, id := range ended {
		if err := revokeDeviceRows(ctx, a.tx, id, now); err != nil {
			return err
		}
	}
	return nil
}

// workloadRemovalSQL gives the time at which the expiry step removes each instance (remove_ms), with ?2 the lifetime
// of an instance without a certificate and ?3 the grace of the keys in memory after the outage budget of the profile.
const workloadRemovalSQL = `SELECT i.device_id, i.class_id, coalesce(c.end_ms, i.enrolled_ms + ?2) +
		CASE i.keys WHEN 'memory' THEN p.outage_budget_ms + ?3 ELSE coalesce(c.life_ms, ?2) END AS remove_ms
	FROM workload_instances i
	JOIN workload_classes wc ON wc.id = i.class_id
	JOIN profiles p ON p.id = wc.profile_id
	LEFT JOIN (SELECT device_id, max(not_after_ms) AS end_ms, max(not_after_ms - not_before_ms) AS life_ms
		FROM issued_certs WHERE kind = 'operational' GROUP BY device_id) c ON c.device_id = i.device_id`

// suspendWarning tells the review of a suspension that the instances of the class do not renew, and when the expiry
// step removes the first and the last of them (S-636).
func (c *changeSet) suspendWarning(ctx context.Context, w *workloadClassRow) error {
	var n int
	var first, last sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT count(*), min(remove_ms), max(remove_ms) FROM (`+workloadRemovalSQL+`)
		WHERE class_id = ?1`, w.id, (24*time.Hour).Milliseconds(), workloadMemoryGrace.Milliseconds()).Scan(&n, &first, &last)
	if err != nil || n == 0 {
		return err
	}
	at := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }
	c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("The class %s is suspended: its %d instances get no new "+
		"certificate. When the class stays suspended, the expiry step removes them: the first at %s, the last at %s. "+
		"After a resume, a removed instance must enroll again.", w.name, n, at(first.Int64), at(last.Int64)))
	return nil
}

// revokedInstance makes the revocation of an instance by an admin last (S-625): the pod of an instance of the
// ServiceAccount mode does not enroll again, and the open tokens with the fixed name of the instance are revoked.
// S-654: also the open class token that enrolled the instance (a token without a fixed name with uses left). A device
// that is not an instance: nothing.
func (c *changeSet) revokedInstance(ctx context.Context, device string) error {
	var class, name string
	var pod, tokenID sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT class_id, name, pod_uid, token_id FROM workload_instances
		WHERE device_id = ?`, device).Scan(&class, &name, &pod, &tokenID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if pod.String != "" {
		if err := c.exec(ctx, `INSERT OR IGNORE INTO workload_revoked_pods (class_id, pod_uid, revoked_ms)
			VALUES (?, ?, ?)`, class, pod.String, c.now); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("The instance %s is revoked: its pod does not enroll "+
			"again with its ServiceAccount token. A new pod enrolls: to stop the application, stop its pods or "+
			"suspend the class.", name))
	}
	res, err := c.tx.ExecContext(ctx, `UPDATE workload_tokens SET revoked_ms = ? WHERE class_id = ? AND instance = ?
		AND revoked_ms IS NULL`, c.now, class, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("The instance %s is revoked: %d open tokens with its "+
			"name are revoked too.", name, n))
	}
	return c.revokedToken(ctx, class, name, tokenID.String)
}

// revokedToken revokes the open class token that enrolled the instance name (S-654), behind the gate
// check/fixes-0.59. The other instances of that token keep their certificates.
func (c *changeSet) revokedToken(ctx context.Context, class, name, token string) error {
	if token == "" {
		return nil
	}
	if open, err := gateOpen(ctx, c.apply, featureFixes059); err != nil || !open {
		return err
	}
	res, err := c.tx.ExecContext(ctx, `UPDATE workload_tokens SET revoked_ms = ? WHERE id = ? AND class_id = ?
		AND revoked_ms IS NULL`, c.now, token, class)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		var others int
		if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM workload_instances WHERE token_id = ?
			AND name <> ?`, token, name).Scan(&others); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("The instance %s is revoked: the class token %s that "+
			"enrolled it is revoked too (it does not enroll again). %d other instances of that token keep their "+
			"certificates.", name, token, others))
	}
	return nil
}

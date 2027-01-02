package fsm

// The reductions of the identity of the callers (plan 77 step b, ADR-0104 item 3, questions 651, 654, 660, 670). The
// state machine compares the identity fields of each old entitlement of a subject (a stored signature of a voter, or
// the shadow of the last compare) with the current fields, and records each reduction with an end. The server nodes
// give the callers with a reduction a row (step c). Before the gate services/identity-cert, no node records anything;
// the triggers of migration 94 write identity_dirty also before the gate, so Apply empties it before and after each
// entry (F2): the state is the same on nodes that migrated at different indexes.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// FeatureIdentityCert is the gate of plan 77 (ADR-0104 item 7): after it, the state machine records the reductions,
// and (step c) a host with the capability gets the mode certificate after the warm-up.
const FeatureIdentityCert = statemodel.FeatureIdentityCert

const featureIdentityCert = FeatureIdentityCert

var (
	entitlementLimitMs = statemodel.EntitlementLimit.Milliseconds()
	clockToleranceMs   = pki.ClockTolerance.Milliseconds()
)

// queuedCommit is a device of the local queue of a node that commits in this entry (question 660): its host number
// was in the IP pool lease of the signer.
type queuedCommit struct{ device, token string }

// before94 is only for the tests of a node that runs a release before 0.60 (no migration 94): the state machine then
// has the result of that release (TestIdentityMigrationIndexes).
var before94 bool

// emptyIdentityDirty empties identity_dirty (before and after each entry, F2).
func emptyIdentityDirty(ctx context.Context, tx *sql.Tx) error {
	if before94 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM identity_dirty`)
	return err
}

// identityBounds are the bounds of the ends (the largest of the networks of the state).
type identityBounds struct {
	sv, life, unmanagedLife   int64 // the largest SignedValidity, operational lifetime, lifetime of an unmanaged device
	lostDevice, lostUnmanaged int64
}

// bound is the largest time from the signature of an entitlement to the end of a certificate from it.
func (b identityBounds) bound(unmanaged bool) int64 {
	if unmanaged {
		return b.sv + max(b.life, b.unmanagedLife)
	}
	return b.sv + b.life
}

// lost is the latest end of a certificate from a signature that the state does not have (a signature that a voter
// overwrote, a signature of a refused batch) for a compare at the time t (boundedSealTime): a voter signs with at most
// this time plus the tolerance; a bound that became smaller keeps its old end (identity_bounds).
func (b identityBounds) lost(t int64, unmanaged bool) int64 {
	end := t + timeToleranceMs + b.bound(unmanaged) + clockToleranceMs + timeToleranceMs
	if unmanaged {
		return max(end, b.lostUnmanaged, b.lostDevice)
	}
	return max(end, b.lostDevice)
}

// storedUntil is the end of a stored signature for the ends of the reductions at the time t (S-691): a
// voter with a clock that is ahead (or a false one) can store an end years ahead; before the gate check/fixes-0.60 the
// state machine accepts each time, and after it the time is compared with the seal of the entry only. No honest
// signature is valid for longer than EntitlementLimit.
func storedUntil(t, validUntil int64) int64 {
	return min(validUntil, t+timeToleranceMs+entitlementLimitMs)
}

// longest is the end of a reduction of a subject whose fields can not be computed: EntitlementLimit as the validity
// and the largest lifetime of the network.
func (b identityBounds) longest(t int64) int64 {
	return max(t+timeToleranceMs+entitlementLimitMs+max(b.life, b.unmanagedLife, entitlementLimitMs)+clockToleranceMs+
		timeToleranceMs, b.lostDevice, b.lostUnmanaged)
}

// networkBounds returns the current bounds of the network: the largest SignedValidity (EntitlementValidity of a
// device of each profile and of a device without one), the largest operational lifetime, and the lifetime of an
// unmanaged device.
func networkBounds(ctx context.Context, q querier, networkID string, lifetimes bool) (sv, life, unmanaged int64, err error) {
	var setting, unmanagedMax int64
	if err := q.QueryRowContext(ctx, `SELECT max_replica_staleness_ms, unmanaged_max_lifetime_ms FROM networks WHERE id = ?`,
		networkID).Scan(&setting, &unmanagedMax); err != nil {
		return 0, 0, 0, err
	}
	budgets := []int64{pki.DefaultOutageBudget.Milliseconds()}
	rows, err := q.QueryContext(ctx, `SELECT outage_budget_ms FROM profiles WHERE network_id = ?`, networkID)
	if err != nil {
		return 0, 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var b int64
		if err := rows.Scan(&b); err != nil {
			return 0, 0, 0, err
		}
		budgets = append(budgets, b)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, 0, err
	}
	for _, b := range budgets {
		d := time.Duration(setting) * time.Millisecond // as statemodel.EntitlementValidity
		switch {
		case setting < 0:
			d = statemodel.EntitlementLimit
		case setting == 0:
			d = time.Duration(b) * time.Millisecond
		}
		sv = max(sv, statemodel.SignedValidity(min(d, statemodel.EntitlementLimit)).Milliseconds())
		life = max(life, pki.OperationalLifetime(time.Duration(b)*time.Millisecond).Milliseconds())
	}
	if !lifetimes { // before the gate of release 0.24 the entitlements have no lifetime
		life = entitlementLimitMs
	}
	return sv, life, max(unmanagedMax, entitlementLimitMs), nil
}

// lifetimesOn reports whether the entitlements have the lifetimes (the gate of release 0.24, statemodel).
func lifetimesOn(ctx context.Context, q querier) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, featureFixes024).Scan(&on)
	return on, err
}

// loadIdentityBounds returns the bounds at the time t of the ends (boundedSealTime). A network marked net:<id> (a setting of the
// bounds changed in this entry) gets its new bound; when the bound became smaller, the old bound stays as the latest
// end of a certificate from a lost signature (a voter signed with the old settings until t).
func loadIdentityBounds(ctx context.Context, a *apply, t int64) (identityBounds, error) {
	var b identityBounds
	lifetimes, err := lifetimesOn(ctx, a.tx)
	if err != nil {
		return b, err
	}
	nets, err := column(ctx, a.tx, `SELECT id FROM networks ORDER BY id`)
	if err != nil {
		return b, err
	}
	for _, id := range nets {
		sv, life, unmanaged, err := networkBounds(ctx, a.tx, id, lifetimes)
		if err != nil {
			return b, err
		}
		var marked bool
		if err := a.tx.QueryRowContext(ctx, `SELECT count(*) > 0 FROM identity_dirty WHERE subject_id = ?`, "net:"+id).
			Scan(&marked); err != nil {
			return b, err
		}
		cur := identityBounds{sv: sv, life: life, unmanagedLife: unmanaged}
		for _, kind := range []string{"device", "unmanaged"} {
			now := cur.bound(kind == "unmanaged")
			var stored, lost int64
			err := a.tx.QueryRowContext(ctx, `SELECT bound_ms, lost_end_ms FROM identity_bounds WHERE network_id = ? AND kind = ?`,
				id, kind).Scan(&stored, &lost)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				stored, lost, marked = now, 0, true
			case err != nil:
				return b, err
			}
			if marked {
				if now < stored {
					lost = max(lost, t+timeToleranceMs+stored+clockToleranceMs+timeToleranceMs)
				}
				if _, err := a.tx.ExecContext(ctx, `INSERT INTO identity_bounds VALUES (?, ?, ?, ?)
					ON CONFLICT (network_id, kind) DO UPDATE SET bound_ms = excluded.bound_ms, lost_end_ms = excluded.lost_end_ms`,
					id, kind, now, lost); err != nil {
					return b, err
				}
			}
			if kind == "device" {
				b.lostDevice = max(b.lostDevice, lost)
			} else {
				b.lostUnmanaged = max(b.lostUnmanaged, lost)
			}
		}
		b.sv, b.life, b.unmanagedLife = max(b.sv, sv), max(b.life, life), max(b.unmanagedLife, unmanaged)
	}
	return b, nil
}

// identityCertOn reports whether the gate services/identity-cert is enabled (it opens it when all nodes report it).
func identityCertOn(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureIdentityCert)
}

// identityTime is the time of the state for the reductions of this entry. Before the first sealed entry of a new network
// the state has no time (0): then it is the time of the seal of this entry. Else the warm-up and each end of a reduction
// ended in 1970. The InitNetwork has no seal (1). It is the time for the start and the removal of a reduction; the ends
// and the warm-up use boundedSealTime.
func identityTime(a *apply) int64 {
	if a.hwm > 0 {
		return a.hwm
	}
	return max(a.env.GetSubmittedMs(), 1)
}

// startIdentityCert runs once when the gate services/identity-cert opens (the enable in featureLack and
// recordEnabled), and again at each restore and RecoverCluster (restore; question 654, 670, plan 77 §4.5): it marks
// each subject, so that recordReductions compares each stored signature and writes the shadow of each subject, sets
// the latest end of a lost signature to the longest one (the state can not show that no setting of the validity
// became smaller in the last EntitlementLimit: V is EntitlementLimit), and sets the end of the warm-up.
func startIdentityCert(ctx context.Context, a *apply, restore bool) error {
	t, err := boundedSealTime(ctx, a)
	if err != nil {
		return err
	}
	if restore {
		// The state is from a backup, and the entry is newer: the signatures after the backup are lost.
		t = max(t, a.env.GetSubmittedMs())
	}
	lifetimes, err := lifetimesOn(ctx, a.tx)
	if err != nil {
		return err
	}
	nets, err := column(ctx, a.tx, `SELECT id FROM networks ORDER BY id`)
	if err != nil {
		return err
	}
	for _, id := range nets {
		sv, life, unmanaged, err := networkBounds(ctx, a.tx, id, lifetimes)
		if err != nil {
			return err
		}
		cur := identityBounds{sv: sv, life: life, unmanagedLife: unmanaged}
		for _, kind := range []string{"device", "unmanaged"} {
			l := life
			if kind == "unmanaged" {
				l = max(life, unmanaged)
			}
			lost := t + timeToleranceMs + entitlementLimitMs + l + clockToleranceMs + timeToleranceMs
			if _, err := a.tx.ExecContext(ctx, `INSERT INTO identity_bounds VALUES (?, ?, ?, ?)
				ON CONFLICT (network_id, kind) DO UPDATE SET bound_ms = excluded.bound_ms,
				lost_end_ms = max(lost_end_ms, excluded.lost_end_ms)`, id, kind, cur.bound(kind == "unmanaged"), lost); err != nil {
				return err
			}
		}
		// B = V + L + the tolerances (plan 77 §4.5), L of a device with an agent: an unmanaged device of the state always
		// has a row. After a restore, L is also the lifetime of an unmanaged device, when the network permits them: the
		// state does not have a device that an admin authorized after the backup, so it has no row (S-693). V is the
		// longest validity of a signature, so the stored ends are not in B (storedUntil, S-691).
		longest := life
		if restore {
			var unmanagedMax int64 // 0: off (networkBounds gives its floor then)
			if err := a.tx.QueryRowContext(ctx, `SELECT unmanaged_max_lifetime_ms FROM networks WHERE id = ?`, id).
				Scan(&unmanagedMax); err != nil {
				return err
			}
			longest = max(life, unmanagedMax)
		}
		from := t + timeToleranceMs + entitlementLimitMs + longest + clockToleranceMs + timeToleranceMs
		if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET identity_cert_from_ms = max(coalesce(identity_cert_from_ms, 0), ?)
			WHERE id = ?`, from, id); err != nil {
			return err
		}
	}
	for _, q := range []string{`INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices`,
		`INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens`,
		`INSERT OR IGNORE INTO identity_dirty SELECT 'lease:' || id FROM nodes`} {
		if _, err := a.tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// restartIdentityCert starts a new warm-up after a restore or a RecoverCluster, when the gate is enabled.
func restartIdentityCert(ctx context.Context, a *apply) error {
	if on, err := recorded(ctx, a, featureIdentityCert); err != nil || !on {
		return err
	}
	return startIdentityCert(ctx, a, true)
}

// identityNow is the current identity of a subject (the set queries).
type identityNow struct {
	fields    *raftv1.IdentityFields // nil: no entitlement
	lifetime  int64                  // the max_lifetime_ms of the current entitlement (0: none or no limit)
	unmanaged bool
	err       error // the fields can not be computed from the state
}

// identityCurrent returns the current identity of each subject in identity_dirty (devices, tokens and leases; each
// subject of these kinds gets an entry). It reads the fields of all subjects together, with a few set queries for
// each table; TestIdentityFieldsOracle compares them with the projection of statemodel.Entitlement.
func identityCurrent(ctx context.Context, q querier) (map[string]*identityNow, error) {
	out := map[string]*identityNow{}
	ids, err := column(ctx, q, `SELECT subject_id FROM identity_dirty ORDER BY subject_id`)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if statemodel.IdentitySubject(id) {
			out[id] = &identityNow{}
		}
	}
	if len(out) == 0 {
		return out, nil
	}
	lifetimes, err := lifetimesOn(ctx, q)
	if err != nil {
		return nil, err
	}
	groups, err := identityGroupRows(ctx, q)
	if err != nil {
		return nil, err
	}
	if err := identityDevices(ctx, q, out, groups, lifetimes); err != nil {
		return nil, err
	}
	if err := identityTokens(ctx, q, out, groups, lifetimes); err != nil {
		return nil, err
	}
	if err := identityLeases(ctx, q, out); err != nil {
		return nil, err
	}
	return out, nil
}

// identityGroupRows returns the groups of the dirty devices and tokens by their source: p (the profile), d (the
// device), u (the owner).
func identityGroupRows(ctx context.Context, q querier) (map[string]map[byte][]string, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT x.subject_id, 'p', g.name FROM identity_dirty x JOIN devices d ON d.id = x.subject_id
			JOIN profile_groups pg ON pg.profile_id = d.owner_profile_id JOIN groups g ON g.id = pg.group_id
			WHERE g.deleted_ms IS NULL
		UNION ALL SELECT x.subject_id, 'd', g.name FROM identity_dirty x JOIN device_groups dg ON dg.device_id = x.subject_id
			JOIN groups g ON g.id = dg.group_id WHERE g.deleted_ms IS NULL
		UNION ALL SELECT x.subject_id, 'u', g.name FROM identity_dirty x JOIN devices d ON d.id = x.subject_id
			JOIN user_groups ug ON ug.user_id = d.owner_user_id JOIN groups g ON g.id = ug.group_id WHERE g.deleted_ms IS NULL
		UNION ALL SELECT x.subject_id, 'p', g.name FROM identity_dirty x JOIN tokens t ON t.id = x.subject_id
			JOIN profile_groups pg ON pg.profile_id = t.profile_id JOIN groups g ON g.id = pg.group_id
			WHERE g.deleted_ms IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[byte][]string{}
	for rows.Next() {
		var id, src, name string
		if err := rows.Scan(&id, &src, &name); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[byte][]string{}
		}
		out[id][src[0]] = append(out[id][src[0]], name)
	}
	return out, rows.Err()
}

// identityDevices fills the devices (as statemodel.Entitlement).
func identityDevices(ctx context.Context, q querier, out map[string]*identityNow, groups map[string]map[byte][]string,
	lifetimes bool) error {
	rows, err := q.QueryContext(ctx, `SELECT d.id, n.cidr4, n.cidr6, n.dns_zone, d.name, d.state, d.ip4, d.ip6,
			coalesce(u.login, ''), d.nebula_pubkey, d.restricted_until_ms IS NOT NULL, d.consent_restricted_ms IS NOT NULL,
			EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)
				AND EXISTS (SELECT 1 FROM restricted_devices r WHERE r.device_id = d.id),
			EXISTS (SELECT 1 FROM k8s_proxies WHERE device_id = d.id) OR EXISTS (SELECT 1 FROM workload_instances
				WHERE device_id = d.id),
			EXISTS (SELECT 1 FROM workload_instances i JOIN workload_classes w ON w.id = i.class_id
				WHERE i.device_id = d.id AND w.state = 'suspended'),
			d.owner_profile_id IS NOT NULL, coalesce(p.outage_budget_ms, 0), p.id IS NOT NULL,
			um.device_id IS NOT NULL, n.unmanaged_max_lifetime_ms, coalesce(um.issue_lifetime_ms, 0)
		FROM identity_dirty x JOIN devices d ON d.id = x.subject_id JOIN networks n ON n.id = d.network_id
		LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		LEFT JOIN unmanaged_devices um ON um.device_id = d.id`, featureGatekeeper)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, cidr4, cidr6, zone, name, state, ip4, ip6, login string
		var pub []byte
		var restricted, consent, cause, service, suspended, hasProfile, profileFound, unmanaged bool
		var budget, unmanagedMax, issueLifetime int64
		if err := rows.Scan(&id, &cidr4, &cidr6, &zone, &name, &state, &ip4, &ip6, &login, &pub, &restricted, &consent,
			&cause, &service, &suspended, &hasProfile, &budget, &profileFound, &unmanaged, &unmanagedMax, &issueLifetime); err != nil {
			return err
		}
		now := out[id]
		if now == nil {
			continue
		}
		var operational bool
		switch state {
		case "active":
			operational = !suspended
		case "pending", "quarantined", "lapsed":
		default:
			continue // no entitlement
		}
		now.unmanaged = unmanaged
		var networks []string
		for _, p := range [][2]string{{ip4, cidr4}, {ip6, cidr6}} {
			a, err := netip.ParseAddr(p[0])
			if err != nil {
				now.err = err
				break
			}
			c, err := netip.ParsePrefix(p[1])
			if err != nil {
				now.err = err
				break
			}
			networks = append(networks, netip.PrefixFrom(a, c.Bits()).String())
		}
		if now.err != nil {
			continue
		}
		if lifetimes {
			b := pki.DefaultOutageBudget
			if hasProfile && profileFound {
				b = time.Duration(budget) * time.Millisecond
			}
			now.lifetime = pki.OperationalLifetime(b).Milliseconds()
			if unmanaged {
				now.lifetime = min(unmanagedMax, issueLifetime)
			}
		}
		now.fields = &raftv1.IdentityFields{}
		if !operational {
			continue
		}
		g := groups[id]
		var all []string
		switch {
		case service:
			all, now.err = pki.ServiceGroups(g['p'], g['d'])
		case cause: // plan 79 §4.4 (G-06), as statemodel.Groups
			all = []string{policy.GroupRestricted}
		case restricted:
			all = []string{policy.GroupNewDevice}
		case consent:
			all = []string{policy.GroupRestricted}
		default:
			all, now.err = pki.OperationalGroups(g['p'], g['d'], g['u'], login)
		}
		if now.err != nil {
			now.fields = nil
			continue
		}
		now.fields = statemodel.IdentityFieldsOf(&raftv1.Entitlement{Operational: true, Name: statemodel.CertName(name, login, zone),
			NebulaPubkey: pub, Networks: networks, Groups: all})
	}
	return rows.Err()
}

// identityTokens fills the tokens (as the entitlement of a profile token).
func identityTokens(ctx context.Context, q querier, out map[string]*identityNow, groups map[string]map[byte][]string,
	lifetimes bool) error {
	rows, err := q.QueryContext(ctx, `SELECT t.id, t.kind, t.approval_mode, t.revoked_ms IS NOT NULL,
			t.host_number IS NOT NULL, length(coalesce(t.proof_pubkey, x'')) > 0, coalesce(p.outage_budget_ms, 0), p.id IS NOT NULL
		FROM identity_dirty x JOIN tokens t ON t.id = x.subject_id JOIN networks n ON n.id = t.network_id
		LEFT JOIN profiles p ON p.id = t.profile_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind, mode string
		var revoked, host, proof, found bool
		var budget int64
		if err := rows.Scan(&id, &kind, &mode, &revoked, &host, &proof, &budget, &found); err != nil {
			return err
		}
		now := out[id]
		if now == nil || kind != "profile" || revoked || host || !proof {
			continue
		}
		if lifetimes {
			b := pki.DefaultOutageBudget
			if found {
				b = time.Duration(budget) * time.Millisecond
			}
			now.lifetime = pki.OperationalLifetime(b).Milliseconds()
		}
		e := &raftv1.Entitlement{Kind: statemodel.KindToken}
		switch mode {
		case "auto":
			if e.Groups, now.err = pki.OperationalGroups(groups[id]['p'], nil, nil, ""); now.err != nil {
				continue
			}
		case "auto-restricted":
			e.Groups = []string{policy.GroupNewDevice}
		}
		now.fields = statemodel.IdentityFieldsOf(e)
	}
	return rows.Err()
}

// identityLeases fills the IP pool leases of the nodes.
func identityLeases(ctx context.Context, q querier, out map[string]*identityNow) error {
	rows, err := q.QueryContext(ctx, `SELECT x.subject_id, n.cidr4, n.cidr6, l.host_number
		FROM identity_dirty x JOIN nodes s ON s.id = substr(x.subject_id, 7) AND s.state = 'active'
		JOIN networks n ON n.id = s.network_id JOIN ip_leases l ON l.network_id = n.id AND l.node_id = s.id
		WHERE x.subject_id LIKE 'lease:%' ORDER BY x.subject_id, l.host_number`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, cidr4, cidr6 string
		var h uint32
		if err := rows.Scan(&id, &cidr4, &cidr6, &h); err != nil {
			return err
		}
		now := out[id]
		if now == nil {
			continue
		}
		if now.fields == nil {
			now.fields = &raftv1.IdentityFields{Member: true, Networks: []string{cidr4, cidr6}}
		}
		now.fields.Hosts = append(now.fields.Hosts, h)
	}
	return rows.Err()
}

// reductionWriter records reductions at the time of the state since (the larger end stays). t is the time for their
// ends (boundedSealTime).
type reductionWriter struct {
	a     *apply
	t     int64
	since int64
	stmt  *sql.Stmt
}

func newReductionWriter(ctx context.Context, a *apply, t int64) (*reductionWriter, error) {
	st, err := a.tx.PrepareContext(ctx, `INSERT INTO identity_reductions (subject_id, group_name, since_ms, end_ms)
		VALUES (?, ?, ?, ?) ON CONFLICT (subject_id, group_name) DO UPDATE SET since_ms = excluded.since_ms,
		end_ms = max(end_ms, excluded.end_ms)`)
	if err != nil {
		return nil, err
	}
	return &reductionWriter{a: a, t: t, since: identityTime(a), stmt: st}, nil
}

func (w *reductionWriter) record(ctx context.Context, subject, group string, end int64) error {
	_, err := w.stmt.ExecContext(ctx, subject, group, w.since, end)
	return err
}

func (w *reductionWriter) close() { _ = w.stmt.Close() }

// decodeEntitlement decodes a stored signature (magrathea.sign.v1.Signed of an Entitlement).
func decodeEntitlement(raw []byte) (*raftv1.Entitlement, error) {
	s, e := &signv1.Signed{}, &raftv1.Entitlement{}
	if err := proto.Unmarshal(raw, s); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(s.GetBody(), e); err != nil {
		return nil, err
	}
	return e, nil
}

// signatureEnd is the end of a reduction from a stored signature on o with its end validUntil: the last certificate
// from it ends after its lifetime, the clock tolerance of the certificate and the time tolerance; at least the end of
// a lost signature.
func (b identityBounds) signatureEnd(t int64, o *raftv1.Entitlement, validUntil int64) int64 {
	life := o.GetMaxLifetimeMs()
	switch {
	case o.GetKind() == statemodel.KindLease:
		life = b.life // the certificates of the queue have the lifetime of a token
	case life <= 0:
		life = entitlementLimitMs
	}
	return max(storedUntil(t, validUntil)+life+clockToleranceMs+timeToleranceMs, b.lost(t, life > b.life))
}

// recordReductions compares the old entitlements of each subject that this entry changed with its current fields,
// records each reduction, writes the shadow, and removes the reductions that ended (plan 77 §4.2). It runs after each
// handler that the state machine accepts, only after the gate. An error of one subject records a reduction of the
// whole subject with the longest end; the command is not rejected.
func recordReductions(ctx context.Context, a *apply) error {
	if before94 {
		return nil
	}
	if on, err := identityCertOn(ctx, a); err != nil || !on {
		return err
	}
	t := identityTime(a)
	var dirty bool
	if err := a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identity_dirty)`).Scan(&dirty); err != nil {
		return err
	}
	if !dirty && len(a.queued) == 0 { // the usual entry: only the removal by the time of the state
		return removeEndedIdentity(ctx, a, t)
	}
	// Plan 77 §4.4: a dirty device that has a group of an epoch entry gets the epoch (before the compare: the epoch
	// is not an identity field).
	if err := identityEpochJoin(ctx, a); err != nil {
		return err
	}
	endT, err := boundedSealTime(ctx, a)
	if err != nil {
		return err
	}
	b, err := loadIdentityBounds(ctx, a, endT)
	if err != nil {
		return err
	}
	w, err := newReductionWriter(ctx, a, endT)
	if err != nil {
		return err
	}
	defer w.close()
	now, err := identityCurrent(ctx, a.tx)
	if err != nil {
		return err
	}
	if len(now) > 0 {
		if err := compareDirty(ctx, a, w, b, now); err != nil {
			return err
		}
	}
	for _, c := range a.queued {
		end, err := queuedEnd(ctx, a, b, endT, c.token)
		if err != nil {
			return err
		}
		if err := w.record(ctx, c.device, "", end); err != nil {
			return err
		}
	}
	return removeEndedIdentity(ctx, a, t)
}

// compareDirty compares the stored signatures and the shadow of the subjects in now with their current fields.
func compareDirty(ctx context.Context, a *apply, w *reductionWriter, b identityBounds, now map[string]*identityNow) error {
	t := w.t
	type sig struct {
		until int64
		raw   []byte
	}
	sigs := map[string][]sig{}
	rows, err := a.tx.QueryContext(ctx, `SELECT e.subject_id, e.valid_until_ms, e.signed FROM entitlement_signatures e
		JOIN identity_dirty x ON x.subject_id = e.subject_id ORDER BY e.subject_id, e.node_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var s sig
		if err := rows.Scan(&id, &s.until, &s.raw); err != nil {
			rows.Close()
			return err
		}
		sigs[id] = append(sigs[id], s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type shadow struct {
		fields   []byte
		lifetime int64
	}
	shadows := map[string]shadow{}
	rows, err = a.tx.QueryContext(ctx, `SELECT s.subject_id, s.fields, s.lifetime_ms FROM identity_shadow s
		JOIN identity_dirty x ON x.subject_id = s.subject_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var s shadow
		if err := rows.Scan(&id, &s.fields, &s.lifetime); err != nil {
			rows.Close()
			return err
		}
		shadows[id] = s
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	put, err := a.tx.PrepareContext(ctx, `INSERT INTO identity_shadow VALUES (?, ?, ?) ON CONFLICT (subject_id)
		DO UPDATE SET fields = excluded.fields, lifetime_ms = excluded.lifetime_ms`)
	if err != nil {
		return err
	}
	defer put.Close()
	del, err := a.tx.PrepareContext(ctx, `DELETE FROM identity_shadow WHERE subject_id = ?`)
	if err != nil {
		return err
	}
	defer del.Close()
	ids := make([]string, 0, len(now))
	for id := range now {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		cur := now[id]
		lease := strings.HasPrefix(id, statemodel.LeasePrefix)
		ends := map[string]int64{}
		add := func(g string, end int64) { ends[g] = max(ends[g], end) }
		longest := func() {
			end := b.longest(t)
			for _, s := range sigs[id] {
				end = max(end, storedUntil(t, s.until)+max(b.life, b.unmanagedLife, entitlementLimitMs)+clockToleranceMs+timeToleranceMs)
			}
			add("", end)
		}
		if cur.err != nil {
			longest() // the shadow stays: the next compare uses it again
		} else {
			for _, s := range sigs[id] {
				o, err := decodeEntitlement(s.raw)
				if err != nil {
					longest()
					continue
				}
				for _, g := range statemodel.IdentityReductions(statemodel.IdentityFieldsOf(o), cur.fields, lease) {
					add(g, b.signatureEnd(t, o, s.until))
				}
			}
			old, had := shadows[id]
			if had {
				o := &raftv1.IdentityFields{}
				if err := proto.Unmarshal(old.fields, o); err != nil {
					longest()
				} else {
					unmanaged := cur.unmanaged || old.lifetime > b.life
					end := max(b.lost(t, unmanaged), t+timeToleranceMs+b.sv+old.lifetime+clockToleranceMs+timeToleranceMs)
					for _, g := range statemodel.IdentityReductions(o, cur.fields, lease) {
						add(g, end)
					}
				}
			}
			// The shadow: the current fields of a member, with the largest lifetime of that content.
			if cur.fields.GetMember() {
				life := cur.lifetime
				switch {
				case lease:
					life = b.life
				case life <= 0:
					life = entitlementLimitMs
				}
				enc := statemodel.EncodeIdentityFields(cur.fields)
				if had && bytes.Equal(enc, old.fields) {
					life = max(life, old.lifetime)
				}
				if _, err := put.ExecContext(ctx, id, enc, life); err != nil {
					return err
				}
			} else if had {
				if _, err := del.ExecContext(ctx, id); err != nil {
					return err
				}
			}
		}
		groups := make([]string, 0, len(ends))
		for g := range ends {
			groups = append(groups, g)
		}
		slices.Sort(groups)
		for _, g := range groups {
			if err := w.record(ctx, id, g, ends[g]); err != nil {
				return err
			}
		}
	}
	return nil
}

// queuedEnd is the end of the reduction of a device of the local queue of a node that commits (question 660): the
// certificate of the queue has the name of the enroller and the groups of the token, so the new device keeps its row
// (with its key) until the certificates from each signature on the token can not exist any more.
func queuedEnd(ctx context.Context, a *apply, b identityBounds, t int64, token string) (int64, error) {
	end := b.lost(t, false)
	if token == "" {
		return end, nil
	}
	rows, err := a.tx.QueryContext(ctx, `SELECT valid_until_ms, signed FROM entitlement_signatures WHERE subject_id = ?`, token)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var until int64
		var raw []byte
		if err := rows.Scan(&until, &raw); err != nil {
			return 0, err
		}
		o, err := decodeEntitlement(raw)
		if err != nil {
			end = max(end, b.longest(t))
			continue
		}
		end = max(end, b.signatureEnd(t, o, until))
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var recorded int64
	if err := a.tx.QueryRowContext(ctx, `SELECT coalesce(max(end_ms), 0) FROM identity_reductions WHERE subject_id = ?`,
		token).Scan(&recorded); err != nil {
		return 0, err
	}
	return max(end, recorded), nil
}

// reduceOverwritten compares the stored signature of the voter that the new signature e replaces with the current
// content (applySignEntitlements, before the upsert): the state loses the old signature now. ahead: a stored signature
// with a later time is replaced too (S-691).
func reduceOverwritten(ctx context.Context, a *apply, b *identityBounds, current, e *raftv1.Entitlement, ahead int64) error {
	if !statemodel.IdentitySubject(e.GetSubjectId()) {
		return nil
	}
	var until, at int64
	var raw []byte
	err := a.tx.QueryRowContext(ctx, `SELECT time_ms, valid_until_ms, signed FROM entitlement_signatures
		WHERE subject_id = ? AND node_id = ?`, e.GetSubjectId(), e.GetVoterId()).Scan(&at, &until, &raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && at >= e.GetTimeMs() && at <= ahead) {
		return nil // nothing is overwritten
	}
	if err != nil {
		return err
	}
	t, err := boundedSealTime(ctx, a)
	if err != nil {
		return err
	}
	if b.sv == 0 {
		if *b, err = loadIdentityBounds(ctx, a, t); err != nil {
			return err
		}
	}
	w, err := newReductionWriter(ctx, a, t)
	if err != nil {
		return err
	}
	defer w.close()
	o, err := decodeEntitlement(raw)
	if err != nil {
		return w.record(ctx, e.GetSubjectId(), "", max(b.longest(t), storedUntil(t, until)+max(b.life, b.unmanagedLife,
			entitlementLimitMs)+clockToleranceMs+timeToleranceMs))
	}
	for _, g := range statemodel.IdentityReductions(statemodel.IdentityFieldsOf(o), statemodel.IdentityFieldsOf(current),
		strings.HasPrefix(e.GetSubjectId(), statemodel.LeasePrefix)) {
		if err := w.record(ctx, e.GetSubjectId(), g, b.signatureEnd(t, o, until)); err != nil {
			return err
		}
	}
	return nil
}

// IdentityCertFrom returns the end of the warm-up of the network (0: the gate is not enabled; plan 77 §4.5).
func IdentityCertFrom(ctx context.Context, q querier, networkID string) (int64, error) {
	var from sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT identity_cert_from_ms FROM networks WHERE id = ?`, networkID).Scan(&from)
	if err != nil {
		return 0, fmt.Errorf("the end of the warm-up: %w", err)
	}
	return from.Int64, nil
}

package statemodel

// The entitlements of ADR-0052 (release 0.18): what the signer of a node may issue for a device. The state machine
// and the server compute the same content from the state; the voters sign it.

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"google.golang.org/protobuf/proto"
)

// NodeCertLifetime is the lifetime of the certificate of a server node (plans/08 G4: 30 days).
const NodeCertLifetime = 30 * 24 * time.Hour

// FeatureFixes024 is the gate of release 0.24 (the same as fsm.FeatureFixes024): after it, the entitlements have the
// lifetimes (S-09, ADR-0057). The state machine and the server read the ratchet (enabled_features), so that both
// compute the same content.
const FeatureFixes024 = "check/fixes-0.24"

// lifetimesOn reports whether the entitlements have the lifetimes (the gate of release 0.24 is in the ratchet).
func lifetimesOn(ctx context.Context, q Querier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, FeatureFixes024).Scan(&n)
	return n > 0, err
}

// FeatureK8sIdentity is the gate of release 0.54 (the same as fsm.FeatureK8sIdentity, plan 66 §5): after it, the
// entitlement of the device of a Kubernetes proxy has its signing key, the field service and the publication, and the
// entitlement of a publication the field service (the statement ServiceIdKey). A node before it computes the content
// without them.
const FeatureK8sIdentity = "k8s/identity"

// k8sIdentityOn reports whether the gate k8s/identity is enabled.
func k8sIdentityOn(ctx context.Context, q Querier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, FeatureK8sIdentity).Scan(&n)
	return n > 0, err
}

// deviceLifetimes returns the lifetimes of the certificates of a device of the profile (empty: the defaults): the
// operational certificate (pki.OperationalLifetime of the outage budget) and the bootstrap certificate.
func deviceLifetimes(ctx context.Context, q Querier, profile string) (operational, bootstrap time.Duration, err error) {
	budget, boot := pki.DefaultOutageBudget, pki.DefaultBootstrapLifetime
	if profile != "" {
		var b, l int64
		if err := q.QueryRowContext(ctx, `SELECT outage_budget_ms, bootstrap_lifetime_ms FROM profiles WHERE id = ?`,
			profile).Scan(&b, &l); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, 0, err
		} else if err == nil {
			budget, boot = time.Duration(b)*time.Millisecond, time.Duration(l)*time.Millisecond
		}
	}
	return pki.OperationalLifetime(budget), boot, nil
}

// EntitlementLimit is the longest validity of a signature on an entitlement (ADR-0052), also when
// max_replica_staleness is off.
const EntitlementLimit = 30 * 24 * time.Hour

// Entitlement returns the content of the entitlement of the device or the server node: without the voter, the time
// and the end. nil: the subject gets no certificate (suspended, revoked, removed, unknown, a node without its key).
func Entitlement(ctx context.Context, q Querier, deviceID string) (*raftv1.Entitlement, error) {
	switch {
	case strings.HasPrefix(deviceID, "nod_"):
		return nodeEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, "tok_"):
		return tokenEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, LeasePrefix):
		return leaseEntitlement(ctx, q, strings.TrimPrefix(deviceID, LeasePrefix))
	case strings.HasPrefix(deviceID, PublicationPrefix):
		return publicationEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, ClusterPrefix):
		return clusterEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, BridgePrefix):
		return bridgeEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, ServiceIdentityPrefix):
		return serviceEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, WorkloadClassPrefix):
		return workloadEntitlement(ctx, q, deviceID)
	}
	var netID, cidr4, cidr6, zone, name, state, ip4, ip6 string
	var user, profile, login sql.NullString
	var pub, signing []byte
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, n.dns_zone, d.name, d.state, d.ip4, d.ip6,
			d.owner_user_id, d.owner_profile_id, u.login, d.nebula_pubkey, d.signing_pubkey
		FROM devices d JOIN networks n ON n.id = d.network_id LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE d.id = ?`, deviceID).Scan(&netID, &cidr4, &cidr6, &zone, &name, &state, &ip4, &ip6, &user, &profile,
		&login, &pub, &signing)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: deviceID, NebulaPubkey: pub}
	switch state {
	case "active":
		// S-624: an instance of a suspended workload class gets no operational certificate.
		suspended, err := WorkloadSuspended(ctx, q, deviceID)
		if err != nil {
			return nil, err
		}
		e.Operational = !suspended
	case "pending", "quarantined", "lapsed":
	default:
		return nil, nil
	}
	for _, p := range [][2]string{{ip4, cidr4}, {ip6, cidr6}} {
		a, err := netip.ParseAddr(p[0])
		if err != nil {
			return nil, err
		}
		c, err := netip.ParsePrefix(p[1])
		if err != nil {
			return nil, err
		}
		e.Networks = append(e.Networks, netip.PrefixFrom(a, c.Bits()).String())
	}
	// S-09: the lifetimes that the voters authorize (after the gate of release 0.24).
	if on, err := lifetimesOn(ctx, q); err != nil {
		return nil, err
	} else if on {
		op, boot, err := deviceLifetimes(ctx, q, profile.String)
		if err != nil {
			return nil, err
		}
		e.MaxLifetimeMs, e.BootstrapLifetimeMs = op.Milliseconds(), boot.Milliseconds()
		// An unmanaged device (plans/25): the lifetime of the authorization, at most the limit of the network.
		var most, authorized int64
		err = q.QueryRowContext(ctx, `SELECT n.unmanaged_max_lifetime_ms, u.issue_lifetime_ms FROM unmanaged_devices u
			JOIN devices d ON d.id = u.device_id JOIN networks n ON n.id = d.network_id WHERE u.device_id = ?`, deviceID).
			Scan(&most, &authorized)
		if err == nil {
			e.MaxLifetimeMs = min(most, authorized)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if !e.Operational {
		return e, nil // the bootstrap certificate: the device ID, only mg:bootstrap
	}
	e.Name = CertName(name, login.String, zone)
	if e.Groups, err = Groups(ctx, q, deviceID, profile.String, user.String, login.String, false); err != nil {
		return nil, err
	}
	slices.Sort(e.Groups)
	unsafe, err := UnsafeNetworks(ctx, q, deviceID)
	if err != nil {
		return nil, err
	}
	for _, u := range unsafe {
		e.UnsafeNetworks = append(e.UnsafeNetworks, u.String())
	}
	// Plan 66 §5: the device of a Kubernetes proxy, for the statement of its signing key (after the gate).
	if on, err := k8sIdentityOn(ctx, q); err != nil {
		return nil, err
	} else if on {
		var service, publication string
		err := q.QueryRowContext(ctx, `SELECT name, publication_id FROM k8s_proxies WHERE device_id = ?`, deviceID).
			Scan(&service, &publication)
		if err == nil {
			e.SigningPubkey, e.K8SService, e.K8SPublicationId = signing, service, publication
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return e, nil
}

// HostAddrs returns the IPv4 and IPv6 address with host number n (plans/15: the same host number in both). It is
// here, not in the state machine, because the signer uses it and the binary for MIPS has no SQLite (plans/09).
func HostAddrs(p4, p6 netip.Prefix, n uint32) (netip.Addr, netip.Addr, error) {
	size := uint64(1) << (32 - p4.Bits())
	if n == 0 || uint64(n) >= size-1 { // not the network address, not the broadcast address
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("host number %d outside %s", n, p4)
	}
	b4 := p4.Addr().As4()
	v4 := binary.BigEndian.Uint32(b4[:]) + n
	binary.BigEndian.PutUint32(b4[:], v4)
	b6 := p6.Addr().As16()
	binary.BigEndian.PutUint64(b6[8:], uint64(n))
	return netip.AddrFrom4(b4), netip.AddrFrom16(b6), nil
}

// LeaseAddrs returns the addresses of host number n in the networks cidr4 and cidr6 (the check of the signer, plan
// 30 step 3).
func LeaseAddrs(cidr4, cidr6 string, n uint32) (netip.Addr, netip.Addr, error) {
	p4, err4 := netip.ParsePrefix(cidr4)
	p6, err6 := netip.ParsePrefix(cidr6)
	if err4 != nil || err6 != nil || !p4.Addr().Is4() || p4 != p4.Masked() || !p6.Addr().Is6() || p6.Addr().Is4In6() ||
		p6 != p6.Masked() || p6.Bits() > 64 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("the networks %q and %q", cidr4, cidr6)
	}
	return HostAddrs(p4, p6, n)
}

// LeasePrefix is the prefix of the subject of the entitlement of the IP pool lease of a node.
const LeasePrefix = "lease:"

// tokenEntitlement is the entitlement of a profile token for the enrollment without quorum (plan 30, step 3): a
// valid token without a fixed address, its proof key, mode and end, and the groups of a new device of its profile.
func tokenEntitlement(ctx context.Context, q Querier, tokenID string) (*raftv1.Entitlement, error) {
	var netID, zone, kind, mode string
	var profile sql.NullString
	var hash, proof []byte
	var expires int64
	var revoked, host sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT n.id, n.dns_zone, t.kind, t.approval_mode, t.profile_id, t.hash, t.proof_pubkey,
			t.expires_ms, t.revoked_ms, t.host_number
		FROM tokens t JOIN networks n ON n.id = t.network_id WHERE t.id = ?`, tokenID).
		Scan(&netID, &zone, &kind, &mode, &profile, &hash, &proof, &expires, &revoked, &host)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (kind != "profile" || revoked.Valid || host.Valid || len(proof) == 0)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, Kind: "token", NetworkId: netID, SubjectId: tokenID, TokenHash: hash,
		ProofPubkey: proof, ApprovalMode: mode, ExpiresMs: expires, Zone: zone}
	// S-09: a device of the local queue: the bootstrap certificate at most as long as an operational one.
	if on, err := lifetimesOn(ctx, q); err != nil {
		return nil, err
	} else if on {
		op, boot, err := deviceLifetimes(ctx, q, profile.String)
		if err != nil {
			return nil, err
		}
		e.MaxLifetimeMs, e.BootstrapLifetimeMs = op.Milliseconds(), min(boot, op).Milliseconds()
	}
	switch mode {
	case "auto":
		if e.Groups, err = Groups(ctx, q, "", profile.String, "", "", false); err != nil {
			return nil, err
		}
		slices.Sort(e.Groups)
	case "auto-restricted":
		e.Groups = []string{policy.GroupNewDevice}
	}
	return e, nil
}

// leaseEntitlement is the entitlement of the IP pool lease of a node (plan 30, step 3).
func leaseEntitlement(ctx context.Context, q Querier, nodeID string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6 string
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6 FROM nodes s JOIN networks n ON n.id = s.network_id
		WHERE s.id = ? AND s.state = 'active'`, nodeID).Scan(&netID, &cidr4, &cidr6)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT host_number FROM ip_leases WHERE network_id = ? AND node_id = ? ORDER BY host_number`,
		netID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	e := &raftv1.Entitlement{Version: 1, Kind: "lease", NetworkId: netID, SubjectId: LeasePrefix + nodeID, Cidr4: cidr4, Cidr6: cidr6}
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		e.Hosts = append(e.Hosts, h)
	}
	if err := rows.Err(); err != nil || len(e.Hosts) == 0 {
		return nil, err
	}
	return e, nil
}

// nodeEntitlement is the entitlement of the certificate of a server node (NodeCertificate): the node ID as the
// name, its addresses, its groups and unsafe networks, its Nebula key (from its version report).
func nodeEntitlement(ctx context.Context, q Querier, nodeID string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6, ip4, ip6, state string
	var pub []byte
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, s.ip4, s.ip6, s.state, s.nebula_pubkey
		FROM nodes s JOIN networks n ON n.id = s.network_id WHERE s.id = ?`, nodeID).
		Scan(&netID, &cidr4, &cidr6, &ip4, &ip6, &state, &pub)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (state != "active" || len(pub) == 0)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: nodeID, Name: nodeID, NebulaPubkey: pub, Operational: true}
	if on, err := lifetimesOn(ctx, q); err != nil { // S-09
		return nil, err
	} else if on {
		e.MaxLifetimeMs = NodeCertLifetime.Milliseconds()
	}
	for _, p := range [][2]string{{ip4, cidr4}, {ip6, cidr6}} {
		a, err := netip.ParseAddr(p[0])
		if err != nil {
			return nil, err
		}
		c, err := netip.ParsePrefix(p[1])
		if err != nil {
			return nil, err
		}
		e.Networks = append(e.Networks, netip.PrefixFrom(a, c.Bits()).String())
	}
	if e.Groups, err = NodeGroups(ctx, q, nodeID); err != nil {
		return nil, err
	}
	slices.Sort(e.Groups)
	unsafe, err := NodeUnsafeNetworks(ctx, q, nodeID)
	if err != nil {
		return nil, err
	}
	for _, u := range unsafe {
		e.UnsafeNetworks = append(e.UnsafeNetworks, u.String())
	}
	return e, nil
}

// PublicationPrefix is the prefix of the ID of a publication of a Kubernetes Service (ids.Publication).
const PublicationPrefix = "k8p_"

// KindK8sProxy is the kind of the entitlement of a publication and of the certificate of its proxy (plan 56 §5.5).
const KindK8sProxy = "k8s-proxy"

// publicationEntitlement is the entitlement of the device of a publication for a new key of its proxy (plan 56
// §5.5): the cluster (the issuer, the audience, the pinned keys, the namespace of the proxies), the ServiceAccount of
// the publication, and the certificate of its device (the reserved name and address, the groups, the lifetime of the
// profile of the cluster). A device of the publication that is not active (suspended, revoked): nil.
func publicationEntitlement(ctx context.Context, q Querier, pub string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6, zone, profile, name string
	var host uint32
	var device sql.NullString
	e := &raftv1.Entitlement{Version: 1, Kind: KindK8sProxy, SubjectId: pub, Operational: true}
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, n.dns_zone, c.profile_id, c.issuer, c.audience, c.jwks,
			c.proxy_namespace, p.service_account, p.service_account_uid, x.name, x.host_number, x.device_id
		FROM k8s_publications p JOIN k8s_clusters c ON c.id = p.cluster_id JOIN networks n ON n.id = c.network_id
		JOIN k8s_proxies x ON x.publication_id = p.id AND x.replica = 0
		WHERE p.id = ?`, pub).Scan(&netID, &cidr4, &cidr6, &zone, &profile, &e.K8SIssuer, &e.K8SAudience, &e.K8SJwks,
		&e.K8SNamespace, &e.K8SServiceAccount, &e.K8SServiceAccountUid, &name, &host, &device)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.NetworkId = netID
	if device.Valid {
		var state string
		if err := q.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, device.String).Scan(&state); err != nil {
			return nil, err
		}
		if state != "active" {
			return nil, nil
		}
	}
	a4, a6, err := LeaseAddrs(cidr4, cidr6, host)
	if err != nil {
		return nil, err
	}
	for _, p := range [][2]any{{a4, cidr4}, {a6, cidr6}} {
		c, err := netip.ParsePrefix(p[1].(string))
		if err != nil {
			return nil, err
		}
		e.Networks = append(e.Networks, netip.PrefixFrom(p[0].(netip.Addr), c.Bits()).String())
	}
	e.Name = CertName(name, "", zone)
	// Plan 66 §5: the field service of the statement ServiceIdKey (after the gate).
	if on, err := k8sIdentityOn(ctx, q); err != nil {
		return nil, err
	} else if on {
		e.K8SService = name
	}
	profileGroups, err := list(ctx, q, `SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.profile_id = ? AND g.deleted_ms IS NULL`, profile)
	if err != nil {
		return nil, err
	}
	pubGroups, err := list(ctx, q, `SELECT g.name FROM k8s_publication_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.publication_id = ? AND g.deleted_ms IS NULL`, pub)
	if err != nil {
		return nil, err
	}
	if e.Groups, err = pki.ServiceGroups(profileGroups, pubGroups); err != nil {
		return nil, err
	}
	op, _, err := deviceLifetimes(ctx, q, profile)
	if err != nil {
		return nil, err
	}
	e.MaxLifetimeMs = op.Milliseconds()
	return e, nil
}

// ClusterPrefix is the prefix of the ID of a Kubernetes cluster (ids.K8sCluster).
const ClusterPrefix = "k8c_"

// KindK8sCluster is the kind of the entitlement of a cluster: the session of its operator (S-333).
const KindK8sCluster = "k8s-cluster"

// clusterEntitlement is the entitlement of the operator of a Kubernetes cluster (S-333 of SR-2026-12-15): the issuer,
// the audience and the pinned keys of the cluster, and the ServiceAccount of its operator. The signer of a node signs
// a session of the operator only with a valid token of that ServiceAccount.
func clusterEntitlement(ctx context.Context, q Querier, id string) (*raftv1.Entitlement, error) {
	e := &raftv1.Entitlement{Version: 1, Kind: KindK8sCluster, SubjectId: id}
	var operator string
	err := q.QueryRowContext(ctx, `SELECT network_id, issuer, audience, jwks, operator FROM k8s_clusters WHERE id = ?`, id).
		Scan(&e.NetworkId, &e.K8SIssuer, &e.K8SAudience, &e.K8SJwks, &operator)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.K8SNamespace, e.K8SServiceAccount, _ = strings.Cut(operator, "/")
	return e, nil
}

// WorkloadClassPrefix is the prefix of the ID of a workload class (ids.WorkloadClass).
const WorkloadClassPrefix = "wlc_"

// KindK8sWorkload is the kind of the entitlement of a workload class with a ServiceAccount (plan 73 §13 d3): the
// signer of a node attests the token of an instance only against it. It gives no certificate: the instance gets the
// entitlement of its device after the enrollment.
const KindK8sWorkload = "k8s-workload"

// workloadEntitlement is the entitlement of a workload class with a binding to a Kubernetes ServiceAccount: the
// issuer, the audience and the pinned keys of the cluster, and the namespace, the name and the UID of the
// ServiceAccount, and the name of the class. A class without a binding, or a suspended class: nil.
func workloadEntitlement(ctx context.Context, q Querier, id string) (*raftv1.Entitlement, error) {
	e := &raftv1.Entitlement{Version: 1, Kind: KindK8sWorkload, SubjectId: id}
	err := q.QueryRowContext(ctx, `SELECT w.network_id, w.name, c.issuer, c.audience, c.jwks, w.k8s_namespace,
			w.k8s_service_account, w.k8s_service_account_uid
		FROM workload_classes w JOIN k8s_clusters c ON c.id = w.k8s_cluster_id WHERE w.id = ? AND w.state = 'active'`,
		id).Scan(&e.NetworkId, &e.Name, &e.K8SIssuer, &e.K8SAudience, &e.K8SJwks, &e.K8SNamespace,
		&e.K8SServiceAccount, &e.K8SServiceAccountUid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// SameEntitlement reports whether a and b have the same content (without the voter, the time and the end).
func SameEntitlement(a, b *raftv1.Entitlement) bool {
	strip := func(e *raftv1.Entitlement) *raftv1.Entitlement {
		c := proto.Clone(e).(*raftv1.Entitlement)
		c.VoterId, c.TimeMs, c.ValidUntilMs = "", 0, 0
		return c
	}
	return a != nil && b != nil && proto.Equal(strip(a), strip(b))
}

// SignedValidity is the validity of a signature on an entitlement whose subject has the staleness limit d
// (EntitlementValidity): 1.5 × d, at most EntitlementLimit. A voter signs again when less than ResignBelow is left,
// so that the signatures in the replica of a node outlive its staleness limit when the node loses the quorum (the
// renewals stop at the staleness limit, not earlier; ADR-0052).
func SignedValidity(d time.Duration) time.Duration { return min(d*3/2, EntitlementLimit) }

// ResignBelow is the remaining validity of a signature under which the voter signs again: 5/6 of SignedValidity
// (1.25 × d).
func ResignBelow(d time.Duration) time.Duration { return SignedValidity(d) * 5 / 6 }

// EntitlementValidity is the longest validity of a signature on the entitlement of a device: max_replica_staleness
// (plan 08 G3; 0: the outage budget of the profile; off: EntitlementLimit), at most EntitlementLimit.
func EntitlementValidity(ctx context.Context, q Querier, subjectID string) (time.Duration, error) {
	var setting int64
	var budget sql.NullInt64
	// A server node has no profile: the setting of the network, or the default outage budget.
	// A publication of a Kubernetes Service and a cluster: the profile of the cluster. A service identity: the profile
	// of its host (plan 61 §5).
	err := q.QueryRowContext(ctx, `SELECT n.max_replica_staleness_ms, p.outage_budget_ms FROM networks n
		LEFT JOIN devices d ON d.network_id = n.id AND d.id = ?1
		LEFT JOIN profiles p ON p.id = coalesce(d.owner_profile_id, (SELECT c.profile_id FROM k8s_publications x
			JOIN k8s_clusters c ON c.id = x.cluster_id WHERE x.id = ?1), (SELECT profile_id FROM k8s_clusters WHERE id = ?1),
			(SELECT h.owner_profile_id FROM service_identities i JOIN devices h ON h.id = i.device_id WHERE i.id = ?1),
			(SELECT profile_id FROM workload_classes WHERE id = ?1))
		LIMIT 1`, subjectID).Scan(&setting, &budget)
	if err != nil {
		return 0, err
	}
	d := time.Duration(setting) * time.Millisecond
	switch {
	case setting < 0:
		d = EntitlementLimit
	case setting == 0:
		d = pki.DefaultOutageBudget // a device of a user, a server node
		if budget.Valid {
			d = time.Duration(budget.Int64) * time.Millisecond
		}
	}
	return min(d, EntitlementLimit), nil
}

// WorkloadSuspended reports whether the device is an instance of a suspended workload class (plan 73 §12, S-624).
func WorkloadSuspended(ctx context.Context, q Querier, deviceID string) (bool, error) {
	var suspended bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workload_instances i JOIN workload_classes w
		ON w.id = i.class_id WHERE i.device_id = ? AND w.state = 'suspended')`, deviceID).Scan(&suspended)
	return suspended, err
}

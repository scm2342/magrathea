package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// Lifetimes without a profile (plans/08 G4: laptop and phone; plans/02: bootstrap 90 days).
const (
	defaultOutageBudget      = pki.DefaultOutageBudget
	defaultBootstrapLifetime = pki.DefaultBootstrapLifetime
	// defaultKeyRotation: the agent rotates its keys after 12 months (plans/02), or after the key rotation time of
	// the profile when it is not 0.
	defaultKeyRotation = 365 * 24 * time.Hour
)

// deviceInfo is a device with what its certificates need.
type deviceInfo struct {
	id, name, state       string
	ownerUser, ownerLogin string // empty for a profile device
	ownerRemoved          string // the login of a removed owner (release 0.33.2); ownerLogin is then its ID
	profile               string // empty for a user device
	nebulaPub             []byte
	ip4, ip6              netip.Addr
	outageBudget          time.Duration
	bootstrapLifetime     time.Duration
	strictOutbound        bool
	keyEpoch              uint64
	keyRotation           time.Duration
	groups                []string // groups of the operational certificate
	// serviceIDKey is an output of issue: the statement of the signing key of a proxy (plan 66 §5); nil: none.
	serviceIDKey *signv1.Signed
}

// certName returns the name of the operational certificate (plans/02, plans/10): <device>.<login>.<zone> for a
// device of a user, <device>.<zone> for a service device.
func (d *deviceInfo) certName(zone string) string {
	return statemodel.CertName(d.name, d.ownerLogin, zone)
}

// loadDevice reads a device and the groups of its operational certificate from q.
func loadDevice(ctx context.Context, q querier, id string) (*deviceInfo, error) {
	d := &deviceInfo{}
	var user, profile, login, removed sql.NullString
	var ip4, ip6 string
	var budget, boot, rotation sql.NullInt64
	var strict sql.NullBool
	err := q.QueryRowContext(ctx, `SELECT d.id, d.name, d.state, d.owner_user_id, d.owner_profile_id, u.login,
			CASE WHEN u.deleted_ms IS NOT NULL THEN u.removed_login END, d.nebula_pubkey, d.key_epoch, d.ip4, d.ip6, p.outage_budget_ms, p.bootstrap_lifetime_ms, p.strict_outbound,
			p.key_rotation_ms
		FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.id = ?`, id).Scan(&d.id, &d.name, &d.state, &user, &profile, &login, &removed, &d.nebulaPub, &d.keyEpoch, &ip4, &ip6,
		&budget, &boot, &strict, &rotation)
	if err != nil {
		return nil, err
	}
	d.ownerUser, d.profile, d.ownerLogin, d.ownerRemoved = user.String, profile.String, login.String, removed.String
	if d.ip4, err = netip.ParseAddr(ip4); err != nil {
		return nil, err
	}
	if d.ip6, err = netip.ParseAddr(ip6); err != nil {
		return nil, err
	}
	d.outageBudget, d.bootstrapLifetime, d.keyRotation = defaultOutageBudget, defaultBootstrapLifetime, defaultKeyRotation
	if rotation.Int64 > 0 {
		d.keyRotation = time.Duration(rotation.Int64) * time.Millisecond
	}
	if budget.Valid {
		d.outageBudget = time.Duration(budget.Int64) * time.Millisecond
		d.bootstrapLifetime = time.Duration(boot.Int64) * time.Millisecond
		d.strictOutbound = strict.Bool
	}
	if d.groups, err = statemodel.Groups(ctx, q, d.id, d.profile, d.ownerUser, d.ownerLogin, true); err != nil {
		return nil, err
	}
	return d, nil
}

// querier is *sql.DB or *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// operationalLifetime is L = B + M + R with R = L/4, thus L = 4/3 × (B + M) (plans/08 G4). M is the fallback
// margin: the agent installs the bootstrap certificate M before the expiry, and the tunnels to other hosts need the
// operational certificate for the time B after the last renewal.
func operationalLifetime(budget time.Duration) time.Duration { return pki.OperationalLifetime(budget) }

// issue makes the certificates of a device: the bootstrap certificate (if bootstrap), and the operational
// certificate (if operational and the device is active). Each certificate goes into the local issue log.
func (s *Server) issue(ctx context.Context, n *networkInfo, d *deviceInfo, bootstrap, operational bool) (*apiv1.CertBundle, error) {
	// A removed node (RemoveNode, plans/23) does not sign: its CA is not in the bundle any more. Unavailable: the
	// agent tries the next node.
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&state); err != nil {
		return nil, err
	}
	if state != "active" {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("this server node was removed from the network"))
	}
	// A device that this node revoked locally (plans/07).
	if local, err := s.locallyRevoked(ctx); err != nil {
		return nil, err
	} else if local[d.id] {
		return nil, errLocallyRevoked(d.id)
	}
	// A device of the local queue (question 100): the cluster can not revoke it before the replay; its bootstrap
	// certificate is not longer than an operational certificate.
	if s.isQueued(ctx, d.id) {
		d.bootstrapLifetime = min(d.bootstrapLifetime, operationalLifetime(d.outageBudget))
		// An enrollment with OIDC without quorum (question 210): only the bootstrap certificate until the cluster has it.
		if s.queuedOidc(ctx, d.id) {
			operational = false
		}
	}
	// S-624: an instance of a suspended workload class gets no operational certificate on each path (Renew,
	// GetEnrollmentStatus, RotateKeys).
	if operational {
		if suspended, err := statemodel.WorkloadSuspended(ctx, s.cfg.State, d.id); err != nil {
			return nil, err
		} else if suspended {
			operational = false
		}
	}
	now := s.cfg.Now()
	networks := []netip.Prefix{netip.PrefixFrom(d.ip4, n.cidr4.Bits()), netip.PrefixFrom(d.ip6, n.cidr6.Bits())}
	out := &apiv1.CertBundle{}
	type req struct {
		kind     string
		name     string
		groups   []string
		lifetime time.Duration
		dst      *[]byte
	}
	var reqs []req
	if bootstrap {
		// The name of the bootstrap certificate is the device ID, not the FQDN (plans/02, plans/17).
		reqs = append(reqs, req{"bootstrap", d.id, pki.BootstrapGroups(), d.bootstrapLifetime, &out.BootstrapCert})
	}
	var unsafe []netip.Prefix
	if operational && d.state == "active" {
		reqs = append(reqs, req{"operational", d.certName(n.zone), d.groups, operationalLifetime(d.outageBudget),
			&out.OperationalCert})
		// A gateway (plans/24): the networks of its routes.
		var err error
		if unsafe, err = statemodel.UnsafeNetworks(ctx, s.cfg.State, d.id); err != nil {
			return nil, err
		}
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, err
	}
	// Plan 68 §4.2: the operational certificate ends at the end of the network access; the limits from the view (a
	// device of the local queue has the limits of its owner, plan 68 SEC-13). The bootstrap certificate is not capped:
	// with it, the device reaches the server nodes and its owner logs in.
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	idle, err := accessOf(ctx, view, d.id)
	if err != nil {
		return nil, err
	}
	for _, r := range reqs {
		limits := idle
		if r.kind == "bootstrap" {
			limits = nil
		} else if _, ok := capLifetime(idle, r.lifetime, now); !ok {
			continue // less than a minute: only the bootstrap certificate (checkIdle refuses before this)
		}
		// A certificate can not outlive its CA (pki.ErrBeyondCA): shorten it.
		lifetime := min(r.lifetime, ca.Certificate().NotAfter().Sub(now)-time.Minute)
		proof, err := s.proof(ctx, r.kind, d.id) // ADR-0052: the input of the guard of the signer
		if err != nil {
			return nil, err
		}
		req := pki.HostCertRequest{Name: r.name, Networks: networks, Groups: r.groups, PublicKey: d.nebulaPub,
			Lifetime: lifetime, Proof: proof}
		if r.kind == "operational" {
			req.UnsafeNetworks = unsafe
			if proof.ServiceID, err = s.serviceIDRequest(ctx, d.id); err != nil {
				return nil, err
			}
		}
		c, err := issueCert(ca, req, now, limits)
		if err != nil {
			s.metrics.certs.WithLabelValues(r.kind, "error").Inc()
			return nil, fmt.Errorf("issue %s certificate of %s: %w", r.kind, d.id, err)
		}
		s.metrics.certs.WithLabelValues(r.kind, "ok").Inc()
		pem, err := c.MarshalPEM()
		if err != nil {
			return nil, err
		}
		if err := s.recordIssued(ctx, d.id, d.keyEpoch, r.kind, r.groups, proof.Line, c.Fingerprint, c.NotBefore(), c.NotAfter(), now); err != nil {
			return nil, err
		}
		*r.dst = pem
		if r.kind == "operational" {
			d.serviceIDKey = s.serviceIDKey(ctx, proof, c, d.nebulaPub)
		}
	}
	return out, nil
}

// recordIssued writes a certificate into the local issue log (plans/02, plans/07). ReplicateLogs sends the
// log to the cluster in batches (RecordIssuedCerts). line is the numbered line of the signer (S-01a; nil: the
// certificate did not come from the signer process).
func (s *Server) recordIssued(ctx context.Context, deviceID string, keyEpoch uint64, kind string, groups []string,
	line *signv1.Signed, fingerprint func() (string, error), notBefore, notAfter, now time.Time) error {
	return s.recordIssuedSubject(ctx, deviceID, "", keyEpoch, kind, groups, line, fingerprint, notBefore, notAfter, now)
}

// recordIssuedSubject is recordIssued with the subject of a certificate of a service identity in the issue log of its
// host (plan 61 §5).
func (s *Server) recordIssuedSubject(ctx context.Context, deviceID, subject string, keyEpoch uint64, kind string,
	groups []string, line *signv1.Signed, fingerprint func() (string, error), notBefore, notAfter, now time.Time) error {
	fp, err := fingerprint()
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(fp)
	if err != nil {
		return err
	}
	payload, err := proto.Marshal(&raftv1.IssuedCert{Fingerprint: raw, DeviceId: deviceID, NodeId: s.cfg.NodeID,
		Kind: kind, Groups: groups, NotBeforeMs: notBefore.UnixMilli(), NotAfterMs: notAfter.UnixMilli(), KeyEpoch: keyEpoch,
		Line: line, SubjectId: subject})
	if err != nil {
		return err
	}
	// A renewal in the same second gives the same certificate (same times, deterministic Ed25519): one entry.
	if _, err = s.cfg.Local.ExecContext(ctx, `INSERT OR IGNORE INTO local_issued_certs VALUES (?, ?, ?, NULL)`, raw, payload,
		now.UnixMilli()); err != nil {
		return err
	}
	s.kickLogs()
	return nil
}

// NodeCertLifetime is the lifetime of the certificate of a node (plans/08 G4: 30 days; the node renews it after
// 1/4 of the lifetime with its own CA).
const NodeCertLifetime = statemodel.NodeCertLifetime

// NodeGroups returns the groups that the certificate of this node must have (plan 26): its groups and mg:member.
func (s *Server) NodeGroups(ctx context.Context) ([]string, error) {
	return statemodel.NodeGroups(ctx, s.cfg.State, s.cfg.NodeID)
}

// NodeUnsafeNetworks returns the unsafe networks that the certificate of this node must have (plan 27): the
// networks of its routes as a gateway and the default routes of an exit node.
func (s *Server) NodeUnsafeNetworks(ctx context.Context) ([]netip.Prefix, error) {
	return statemodel.NodeUnsafeNetworks(ctx, s.cfg.State, s.cfg.NodeID)
}

// NodeCertificate issues the Nebula certificate of this node from its own CA (plans/02): name = node ID, the
// addresses of the node, its groups (NodeGroups).
func (s *Server) NodeCertificate(ctx context.Context, nebulaPub []byte) ([]byte, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var ip4, ip6 string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT ip4, ip6 FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&ip4, &ip6); err != nil {
		return nil, err
	}
	a4, err := netip.ParseAddr(ip4)
	if err != nil {
		return nil, err
	}
	a6, err := netip.ParseAddr(ip6)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	groups, err := s.NodeGroups(ctx)
	if err != nil {
		return nil, err
	}
	unsafe, err := s.NodeUnsafeNetworks(ctx)
	if err != nil {
		return nil, err
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, err
	}
	proof, err := s.proof(ctx, "node", s.cfg.NodeID)
	if err != nil {
		return nil, err
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: s.cfg.NodeID, Groups: groups, PublicKey: nebulaPub, UnsafeNetworks: unsafe, Proof: proof,
		Networks: []netip.Prefix{netip.PrefixFrom(a4, n.cidr4.Bits()), netip.PrefixFrom(a6, n.cidr6.Bits())},
		Lifetime: min(NodeCertLifetime, ca.Certificate().NotAfter().Sub(now)-time.Minute)}, now)
	if err != nil {
		s.metrics.certs.WithLabelValues("node", "error").Inc()
		return nil, err
	}
	s.metrics.certs.WithLabelValues("node", "ok").Inc()
	if err := s.recordIssued(ctx, "", 0, "operational", groups, proof.Line, c.Fingerprint, c.NotBefore(), c.NotAfter(), now); err != nil {
		return nil, err
	}
	return c.MarshalPEM()
}

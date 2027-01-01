package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// MaxIssuedCertsBatch is the largest batch of RecordIssuedCerts.
const MaxIssuedCertsBatch = 1000

// maxRemovedCerts is the largest number of old certificates that one batch removes (S-592): more than a batch can add.
const maxRemovedCerts = 2 * MaxIssuedCertsBatch

// applyRecordIssuedCerts records a batch of the local issue log of the signing node (plans/02, plans/15). The
// batch is asynchronous: a certificate that is already known is ignored. A node reports only its own
// certificates. If the device was revoked and its address is released, a later not_after makes reuse_after_ms
// later (plans/15).
func applyRecordIssuedCerts(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordIssuedCerts{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordIssuedCerts")
	}
	if n := len(p.GetCerts()); n == 0 || n > MaxIssuedCertsBatch {
		return reject("%d certificates in the batch (1 to %d)", n, MaxIssuedCertsBatch)
	}
	p4, err4 := netip.ParsePrefix(net.cidr4)
	p6, err6 := netip.ParsePrefix(net.cidr6)
	if err4 != nil || err6 != nil {
		return reject("network prefixes")
	}
	removes, err := gateOpen(ctx, a, featureFixes057)
	if err != nil {
		return err
	}
	// The time of the state, not the time of the sender: one node with a time ahead does not remove certificates that
	// the blocklist needs (S-592).
	cutoff := a.hwm - issuedCertKeep.Milliseconds()
	for i, c := range p.GetCerts() {
		switch {
		case len(c.GetFingerprint()) != 32:
			return reject("certificate %d: fingerprint length %d", i, len(c.GetFingerprint()))
		case c.GetNodeId() != a.env.GetSigner():
			return reject("certificate %d: node %q is not the signer", i, c.GetNodeId())
		case c.GetKind() != "bootstrap" && c.GetKind() != "operational":
			return reject("certificate %d: kind %q", i, c.GetKind())
		case c.GetNotAfterMs() <= c.GetNotBeforeMs():
			return reject("certificate %d: not_after is not after not_before", i)
		case len(c.GetGroups()) > 256:
			return reject("certificate %d: %d groups", i, len(c.GetGroups()))
		}
		var device any
		var ip4, ip6, state string
		if c.GetDeviceId() != "" {
			device = c.GetDeviceId()
			if err := a.tx.QueryRowContext(ctx, `SELECT ip4, ip6, state FROM devices WHERE id = ? AND network_id = ?`,
				c.GetDeviceId(), net.id).Scan(&ip4, &ip6, &state); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return reject("certificate %d: unknown device %s", i, c.GetDeviceId())
				}
				return err
			}
		}
		if removes && c.GetNotAfterMs() < cutoff {
			if again, err := lineCameBefore(ctx, a, c); err != nil {
				return err
			} else if again {
				continue // its row was removed
			}
		}
		var subject any // plan 61 §5: only the certificate of a service identity has it
		if c.GetSubjectId() != "" {
			subject = c.GetSubjectId()
		}
		res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issued_certs (fingerprint, network_id, device_id, node_id,
			kind, not_before_ms, not_after_ms, key_epoch, subject_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.GetFingerprint(), net.id, device, c.GetNodeId(), c.GetKind(), c.GetNotBeforeMs(), c.GetNotAfterMs(),
			c.GetKeyEpoch(), subject)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return err
			}
			continue // already known
		}
		for _, g := range c.GetGroups() {
			if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issued_cert_groups VALUES (?, ?)`,
				c.GetFingerprint(), g); err != nil {
				return err
			}
		}
		// The numbered line of the signer (S-01a), the comparison with the state (question 99), and a report of a
		// node that saw it before the log.
		var extra []string
		if on, err := gateOpen(ctx, a, featureIssueLog); err != nil {
			return err
		} else if on {
			if extra, err = recordLine(ctx, a, net.id, c); err != nil {
				return err
			}
		}
		if err := recordAnomaly(ctx, a, net.id, c, extra); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE issue_anomalies SET resolved_index = ? WHERE fingerprint = ?
			AND source = 'observed' AND resolved_index IS NULL`, a.index, c.GetFingerprint()); err != nil {
			return err
		}
		if state != "revoked" {
			continue
		}
		n, _, _, err := hostNumber(p4, p6, ip4, ip6)
		if err != nil {
			return err
		}
		reuse := c.GetNotAfterMs() + pki.ClockTolerance.Milliseconds()
		if _, err := a.tx.ExecContext(ctx, `UPDATE ip_allocations SET reuse_after_ms = max(reuse_after_ms, ?)
			WHERE network_id = ? AND host_number = ? AND device_id IS NULL AND node_id IS NULL`, reuse, net.id, n); err != nil {
			return err
		}
	}
	if !removes {
		return nil
	}
	return removeOldCerts(ctx, a, net.id, cutoff)
}

// issuedCertKeep: a certificate stays in the state this long after its end (S-592).
const issuedCertKeep = 7 * 24 * time.Hour

// removeOldCerts removes the certificates that ended before cutoff, with their groups, at most maxRemovedCerts, the
// oldest first (S-592: the table had no limit). The newest certificate stays, by its end (the hold of the address of a
// revoked device or identity, the views) and by its start (the idle limit), of each device or node, kind, identity, and
// WireGuard bridge (its certificate has the device of its host).
func removeOldCerts(ctx context.Context, a *apply, networkID string, cutoff int64) error {
	const bridge = `EXISTS (SELECT 1 FROM issued_cert_groups g WHERE g.fingerprint = %s.fingerprint AND g.group_name = ?3)`
	same := `n.kind = c.kind AND n.subject_id IS c.subject_id AND ` + fmt.Sprintf(bridge, "n") + ` = ` + fmt.Sprintf(bridge, "c")
	left := int64(maxRemovedCerts)
	// Two statements: "=" uses the index of the devices, "IS" does not.
	for _, host := range []string{`n.device_id = c.device_id`, `n.device_id IS NULL AND n.node_id = c.node_id`} {
		of := `c.device_id IS NOT NULL`
		if strings.Contains(host, "node_id") {
			of = `c.device_id IS NULL`
		}
		res, err := a.tx.ExecContext(ctx, `DELETE FROM issued_certs WHERE fingerprint IN (SELECT c.fingerprint
			FROM issued_certs c WHERE c.network_id = ?1 AND c.not_after_ms < ?2 AND `+of+`
				AND EXISTS (SELECT 1 FROM issued_certs n WHERE `+host+`
					AND (n.not_after_ms, n.fingerprint) > (c.not_after_ms, c.fingerprint) AND `+same+`)
				AND EXISTS (SELECT 1 FROM issued_certs n WHERE `+host+`
					AND (n.not_before_ms, n.fingerprint) > (c.not_before_ms, c.fingerprint) AND `+same+`)
			ORDER BY c.not_after_ms, c.fingerprint LIMIT ?4)`, networkID, cutoff, policy.GroupWireGuardBridge, left)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		left -= n
	}
	return nil
}

// lifetimeSlack: a certificate may be valid this much longer than the limit: the issuer sets notBefore
// pki.ClockTolerance before the issue (plans/08), and rounds.
const lifetimeSlack = pki.ClockTolerance + time.Minute

// recordAnomaly compares a logged certificate of a device with the state (plans/02, question 99): the groups of
// the device (bootstrap: the bootstrap group) and the lifetime of its profile (or the defaults). A difference is
// an anomaly. A group change between the issue and the log can make a false anomaly; the reason says it. extra are
// other reasons (the numbered line, S-01a); they apply also to a certificate of a server node.
func recordAnomaly(ctx context.Context, a *apply, networkID string, c *raftv1.IssuedCert, extra []string) error {
	if c.GetDeviceId() == "" {
		return insertAnomaly(ctx, a, networkID, c, extra)
	}
	var user, profile, login sql.NullString
	var budget, boot sql.NullInt64
	if err := a.tx.QueryRowContext(ctx, `SELECT d.owner_user_id, d.owner_profile_id, u.login, p.outage_budget_ms,
			p.bootstrap_lifetime_ms
		FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.id = ?`, c.GetDeviceId()).Scan(&user, &profile, &login, &budget, &boot); err != nil {
		return err
	}
	opLife, bootLife := pki.OperationalLifetime(pki.DefaultOutageBudget), pki.DefaultBootstrapLifetime
	if budget.Valid {
		opLife = pki.OperationalLifetime(time.Duration(budget.Int64) * time.Millisecond)
		bootLife = time.Duration(boot.Int64) * time.Millisecond
	}
	got := slices.Sorted(slices.Values(c.GetGroups()))
	var want []string
	var limit time.Duration
	if c.GetKind() == "bootstrap" {
		want, limit = pki.BootstrapGroups(), bootLife
	} else {
		removed, err := fixes0332(ctx, a)
		if err != nil {
			return err
		}
		groups, err := statemodel.Groups(ctx, a.tx, c.GetDeviceId(), profile.String, user.String, login.String, removed)
		if err != nil {
			return err
		}
		want, limit = slices.Sorted(slices.Values(groups)), opLife
		// The certificate of the identity of a WireGuard bridge on this device (plan 58 §9): in the issue log of its
		// host, with only mg:wireguard-bridge and the default lifetime.
		if slices.Equal(got, []string{policy.GroupWireGuardBridge}) {
			if bridge, err := existsTx(ctx, a, `SELECT 1 FROM wireguard_bridges WHERE device_id = ? AND deleted_ms IS NULL
				AND nebula_pubkey IS NOT NULL`, c.GetDeviceId()); err != nil {
				return err
			} else if bridge {
				want, limit = got, pki.OperationalLifetime(pki.DefaultOutageBudget)
			}
		}
		// The certificate of a service identity on this device (plan 61 §5): in the issue log of its host, with the
		// groups of the service and mg:device-service, and the lifetime of the host.
		if slices.Contains(got, policy.GroupDeviceService) {
			if ok, err := serviceIdentityGroups(ctx, a.tx, c.GetDeviceId(), got); err != nil {
				return err
			} else if ok {
				want = got
			}
		}
	}
	reasons := extra
	if !slices.Equal(statemodel.WithoutEpochGroups(got), statemodel.WithoutEpochGroups(want)) {
		reasons = append(reasons, fmt.Sprintf("groups %v, the state has %v (also after a group change during the issue)",
			got, want))
	}
	if r := epochAnomaly(got, want); r != "" {
		reasons = append(reasons, r)
	}
	// An unmanaged device (plans/25): the limit is the lifetime of its authorization, or of the device.
	var umLife, umIssue int64
	switch err := a.tx.QueryRowContext(ctx, `SELECT lifetime_ms, issue_lifetime_ms FROM unmanaged_devices WHERE device_id = ?`,
		c.GetDeviceId()).Scan(&umLife, &umIssue); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case c.GetKind() == "operational":
		limit = time.Duration(max(umLife, umIssue)) * time.Millisecond
	}
	if life := time.Duration(c.GetNotAfterMs()-c.GetNotBeforeMs()) * time.Millisecond; life > limit+lifetimeSlack {
		reasons = append(reasons, fmt.Sprintf("lifetime %v, the limit is %v", life, limit))
	}
	return insertAnomaly(ctx, a, networkID, c, reasons)
}

// epochAnomaly compares the identity epoch of a certificate with the state at the time of the log line (plan 77 §4.4):
// a missing or lower epoch is not an anomaly (the device got the epoch after the issue); a higher epoch than the state,
// an epoch of a device without one, two epoch groups or an epoch group that is not a number is.
func epochAnomaly(got, want []string) string {
	epochOf := func(groups []string) (n int64, count int, ok bool) {
		ok = true
		for _, g := range groups {
			if s, found := strings.CutPrefix(g, pki.GroupEpochPrefix); found {
				count++
				v, err := strconv.ParseInt(s, 10, 64)
				if err != nil || v <= 0 || strconv.FormatInt(v, 10) != s {
					ok = false
				}
				n = v
			}
		}
		return n, count, ok
	}
	m, count, ok := epochOf(got)
	n, _, _ := epochOf(want)
	switch {
	case count == 0:
		return ""
	case count > 1 || !ok:
		return fmt.Sprintf("the epoch groups of %v are not valid", got)
	case m > n:
		return fmt.Sprintf("the identity epoch %d, the state has %d", m, n)
	}
	return ""
}

// insertAnomaly records the reasons of a certificate as an anomaly of its content (none: nothing).
func insertAnomaly(ctx context.Context, a *apply, networkID string, c *raftv1.IssuedCert, reasons []string) error {
	if len(reasons) == 0 {
		return nil
	}
	var device any
	if c.GetDeviceId() != "" {
		device = c.GetDeviceId()
	}
	_, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issue_anomalies VALUES (?, ?, 'content', ?, ?, ?, ?, NULL)`,
		c.GetFingerprint(), networkID, c.GetNodeId(), device, c.GetKind()+" certificate: "+strings.Join(reasons, "; "), a.index)
	return err
}

// applyReportUnloggedCert records a certificate that a node saw in its Nebula hostmap and that no issue log has
// (question 99). A certificate in the issue log is not an anomaly: the report is rejected.
func applyReportUnloggedCert(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportUnloggedCert{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportUnloggedCert")
	}
	if len(p.GetFingerprint()) != 32 || len(p.GetIssuerCaFingerprint()) != 32 {
		return reject("fingerprint sizes")
	}
	if err := checkText("name", p.GetName(), 255); err != nil {
		return err
	}
	var logged int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM issued_certs WHERE fingerprint = ?`, p.GetFingerprint()).Scan(&logged); err != nil {
		return err
	}
	if logged > 0 {
		return reject("the certificate is in the issue log")
	}
	var issuer sql.NullString
	if err := a.tx.QueryRowContext(ctx, `SELECT node_id FROM node_cas WHERE fingerprint = ?`, p.GetIssuerCaFingerprint()).Scan(&issuer); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		return err
	}
	reason := fmt.Sprintf("certificate %q seen since %s, not in an issue log; CA of node %s", p.GetName(),
		time.UnixMilli(p.GetFirstSeenMs()).UTC().Format(time.RFC3339), issuer.String)
	res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issue_anomalies VALUES (?, ?, 'observed', ?, NULL, ?, ?, NULL)`,
		p.GetFingerprint(), net.id, a.env.GetSigner(), reason, a.index)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 { // release 0.33 (plan 41 §2.3): a new anomaly
		// S-81: the time of the state (the sender gives up 1 hour after the event time); first_seen is in the reason.
		return webhookEvent(ctx, a, net.id, EventUnloggedCert, max(a.hwm, p.GetFirstSeenMs()), a.env.GetSigner(),
			WebhookObject{Type: "certificate", ID: fmt.Sprintf("%x", p.GetFingerprint()[:8]), Name: p.GetName()},
			WebhookObject{Type: "node", ID: a.env.GetSigner(), Verified: true})
	}
	return nil
}

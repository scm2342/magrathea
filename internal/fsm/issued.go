package fsm

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// MaxIssuedCertsBatch is the largest batch of RecordIssuedCerts.
const MaxIssuedCertsBatch = 1000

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
		res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issued_certs VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			c.GetFingerprint(), net.id, device, c.GetNodeId(), c.GetKind(), c.GetNotBeforeMs(), c.GetNotAfterMs(),
			c.GetKeyEpoch())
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
	return nil
}

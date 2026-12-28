package fsm

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"github.com/scm2342/magrathea/internal/policy"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// Limits of unmanaged devices (plans/25, ADR-0036).
const (
	MaxUnmanagedLifetime = 90 * 24 * time.Hour
	minUnmanagedLifetime = time.Hour
	// UnmanagedIssueWindow is the time after AuthorizeUnmanagedCertificate in which the nodes issue.
	UnmanagedIssueWindow = time.Hour
)

// unmanagedGate returns the maximum lifetime of the gate (0: off).
func (c *changeSet) unmanagedGate(ctx context.Context) (time.Duration, error) {
	var ms int64
	err := c.tx.QueryRowContext(ctx, `SELECT unmanaged_max_lifetime_ms FROM networks WHERE id = ?`, c.net.id).Scan(&ms)
	return time.Duration(ms) * time.Millisecond, err
}

// setUnmanagedClients turns the gate on or off (risk class critical).
func (c *changeSet) setUnmanagedClients(ctx context.Context, o *raftv1.SetUnmanagedClients) error {
	if err := c.require(rolesAdmin, "SetUnmanagedClients"); err != nil {
		return err
	}
	d := time.Duration(o.GetMaxLifetimeMs()) * time.Millisecond
	if d != 0 && (d < 24*time.Hour || d > MaxUnmanagedLifetime) {
		return reject("unmanaged clients: maximum lifetime %v (0: off, else 1 to 90 days)", d)
	}
	return c.exec(ctx, `UPDATE networks SET unmanaged_max_lifetime_ms = ? WHERE id = ?`, o.GetMaxLifetimeMs(), c.net.id)
}

// unmanagedSigningKey is the signing key of an unmanaged device: a value that nobody has a private key for
// (derived from the device ID; the FSM must be deterministic). Thus, the device can never sign a request.
func unmanagedSigningKey(deviceID string) []byte {
	h := sha256.Sum256([]byte("magrathea unmanaged device without a signing key\x00" + deviceID))
	return h[:]
}

func (c *changeSet) checkLifetime(ctx context.Context, ms int64) error {
	gate, err := c.unmanagedGate(ctx)
	if err != nil {
		return err
	}
	if gate == 0 {
		return reject("unmanaged clients are off in this network (magrathea admin unmanaged gate)")
	}
	d := time.Duration(ms) * time.Millisecond
	if d < minUnmanagedLifetime || d > gate {
		return reject("lifetime %v (1 hour to the maximum of the gate, %v)", d, gate)
	}
	return nil
}

// addUnmanagedDevice adds a device with a plain Nebula (risk class high).
func (c *changeSet) addUnmanagedDevice(ctx context.Context, o *raftv1.AddUnmanagedDevice) error {
	if err := c.require(rolesAdmin, "AddUnmanagedDevice"); err != nil {
		return err
	}
	if err := c.checkLifetime(ctx, o.GetLifetimeMs()); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.Device, o.GetDeviceId()):
		return reject("device ID %q invalid", o.GetDeviceId())
	case !validName(o.GetName()):
		return reject("device name %q: a DNS label", o.GetName())
	case len(o.GetNebulaPubkey()) != 32:
		return reject("Nebula public key: %d bytes (32)", len(o.GetNebulaPubkey()))
	case (o.GetOwnerUserId() == "") == (o.GetOwnerProfileId() == ""):
		return reject("exactly one owner: a user or a profile")
	}
	var user, profile any
	if o.GetOwnerUserId() != "" {
		if err := c.mustExist(ctx, "user", o.GetOwnerUserId(), qUser); err != nil {
			return err
		}
		if err := c.mustBeUser(ctx, o.GetOwnerUserId(), true); err != nil { // S-93, F34
			return err
		}
		if err := checkDeviceLimit(ctx, c.apply, o.GetOwnerUserId(), c.now); err != nil {
			return err
		}
		user = o.GetOwnerUserId()
	} else {
		if ok, err := c.exists(ctx, `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`,
			o.GetOwnerProfileId(), c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("profile %q does not exist", o.GetOwnerProfileId())
		}
		profile = o.GetOwnerProfileId()
	}
	if err := c.deviceNameFree(ctx, o.GetName(), o.GetDeviceId()); err != nil {
		return err
	}
	signing := unmanagedSigningKey(o.GetDeviceId())
	if used, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? OR nebula_pubkey = ? OR signing_pubkey = ?`,
		o.GetDeviceId(), o.GetNebulaPubkey(), signing); err != nil {
		return err
	} else if used {
		return reject("the device ID or the Nebula public key is in use")
	}
	hosts, err := freeHosts(ctx, c.tx, c.net.id, c.now, 1, "")
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return reject("no free address in the network")
	}
	ip4, ip6, err := HostAddrs(ctx, c.tx, c.net.id, hosts[0])
	if err != nil {
		return err
	}
	keyID := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: signing}.ID()
	if err := c.exec(ctx, `INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id, state,
		nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms, suspended_with_owner)
		VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, 0, ?, ?, ?, ?, 0)`,
		o.GetDeviceId(), c.net.id, o.GetName(), user, profile, o.GetNebulaPubkey(), signing, keyID[:], hosts[0],
		ip4.String(), ip6.String(), c.now); err != nil {
		return err
	}
	if err := allocateDeviceHost(ctx, c.apply, c.net.id, hosts[0], o.GetDeviceId(), c.now, false); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT INTO unmanaged_devices VALUES (?, ?, 0, 0)`, o.GetDeviceId(), o.GetLifetimeMs())
}

// authorizeUnmanagedCertificate opens the window in which the nodes issue a certificate (risk class high).
func (c *changeSet) authorizeUnmanagedCertificate(ctx context.Context, o *raftv1.AuthorizeUnmanagedCertificate) error {
	if err := c.require(rolesAdmin, "AuthorizeUnmanagedCertificate"); err != nil {
		return err
	}
	if err := c.checkLifetime(ctx, o.GetLifetimeMs()); err != nil {
		return err
	}
	var state string
	err := c.tx.QueryRowContext(ctx, `SELECT d.state FROM unmanaged_devices u JOIN devices d ON d.id = u.device_id
		WHERE u.device_id = ? AND d.network_id = ?`, o.GetDeviceId(), c.net.id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("no unmanaged device %q", o.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if state != "active" {
		return reject("device %s is %s", o.GetDeviceId(), state)
	}
	return c.exec(ctx, `UPDATE unmanaged_devices SET issue_until_ms = ?, issue_lifetime_ms = ? WHERE device_id = ?`,
		c.now+UnmanagedIssueWindow.Milliseconds(), o.GetLifetimeMs(), o.GetDeviceId())
}

// unmanagedGateBefore returns the gate as a SetUnmanagedClients (for the undo operations).
func unmanagedGateBefore(ctx context.Context, q Querier) (*raftv1.SetUnmanagedClients, error) {
	o := &raftv1.SetUnmanagedClients{}
	err := q.QueryRowContext(ctx, `SELECT unmanaged_max_lifetime_ms FROM networks`).Scan(&o.MaxLifetimeMs)
	return o, err
}

// unmanagedWarnings are the notes of the review on unmanaged devices (ADR-0036).
func unmanagedWarnings(ops []*raftv1.Operation) []string {
	days := func(ms int64) string { return fmt.Sprintf("%d days", ms/(24*time.Hour).Milliseconds()) }
	var out []string
	for _, op := range ops {
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_SetUnmanagedClients:
			if ms := v.SetUnmanagedClients.GetMaxLifetimeMs(); ms > 0 {
				out = append(out, "unmanaged clients on: devices with a plain Nebula and certificates of up to "+days(ms)+
					" (ADR-0036)")
			}
		case *raftv1.Operation_AddUnmanagedDevice:
			out = append(out, fmt.Sprintf("unmanaged device %s: a plain Nebula with certificates of %s; it does not get "+
				"the revocations of other hosts, new server nodes or changes of the policy (ADR-0036)",
				v.AddUnmanagedDevice.GetName(), days(v.AddUnmanagedDevice.GetLifetimeMs())))
		case *raftv1.Operation_AuthorizeUnmanagedCertificate:
			out = append(out, fmt.Sprintf("a certificate of %s for the unmanaged device %s: the nodes issue it in the "+
				"next hour", days(v.AuthorizeUnmanagedCertificate.GetLifetimeMs()), v.AuthorizeUnmanagedCertificate.GetDeviceId()))
		}
	}
	return out
}

// unmanagedGroupLoss warns about each unmanaged device that loses a group (F42 of the security review): its
// certificate has the groups of its issue, thus the nodes put it on the blocklist until a new certificate.
func unmanagedGroupLoss(ctx context.Context, q querier, before, after *policy.Model) ([]string, error) {
	ids, err := column(ctx, q, `SELECT device_id FROM unmanaged_devices ORDER BY device_id`)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	groups := func(m *policy.Model, id string) (string, map[string]bool) {
		for _, h := range m.Hosts {
			if h.ID == id {
				set := map[string]bool{}
				for _, g := range h.Groups {
					set[g] = true
				}
				return h.Device, set
			}
		}
		return "", nil
	}
	var out []string
	for _, id := range ids {
		name, was := groups(before, id)
		_, now := groups(after, id)
		if was == nil || now == nil {
			continue
		}
		var lost []string
		for g := range was {
			if !now[g] {
				lost = append(lost, g)
			}
		}
		if len(lost) > 0 {
			slices.Sort(lost)
			out = append(out, fmt.Sprintf("unmanaged device %s loses the groups %s: its certificate goes on the blocklist "+
				"until a new one (magrathea admin unmanaged renew)", name, strings.Join(lost, ", ")))
		}
	}
	return out, nil
}

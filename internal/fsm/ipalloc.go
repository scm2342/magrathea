package fsm

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
)

// FirstDeviceHost is the lowest host number of a device; 1–15 are for nodes and lighthouses (plans/15).
const FirstDeviceHost = 16

// ErrPoolFull means that the network has no free host number.
var ErrPoolFull = errors.New("fsm: no free IP address in the network")

// Querier is *sql.DB or *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// NextDeviceAddrs returns the lowest free device host number of the network at nowMs and its two addresses. The
// leader calls it before it makes an EnrollDevice command; Apply checks the choice again. An address is free if
// it was never used, or if it was released and its reuse time has come (no early reuse, plans/15).
func NextDeviceAddrs(ctx context.Context, q Querier, networkID string, nowMs int64) (n uint32, ip4, ip6 netip.Addr, err error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return 0, ip4, ip6, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return 0, ip4, ip6, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return 0, ip4, ip6, err
	}
	rows, err := q.QueryContext(ctx, `SELECT host_number, reuse_after_ms FROM ip_allocations
		WHERE network_id = ? AND host_number >= ? ORDER BY host_number`, networkID, FirstDeviceHost)
	if err != nil {
		return 0, ip4, ip6, err
	}
	defer rows.Close()
	// The rows are sorted, so each row has h >= next. h > next is a gap: next was never used.
	next := uint32(FirstDeviceHost)
	for rows.Next() {
		var h uint32
		var reuse sql.NullInt64
		if err := rows.Scan(&h, &reuse); err != nil {
			return 0, ip4, ip6, err
		}
		if h > next {
			break
		}
		if reuse.Valid && reuse.Int64 <= nowMs {
			break // released, and free again
		}
		next = h + 1
	}
	if err := rows.Err(); err != nil {
		return 0, ip4, ip6, err
	}
	ip4, ip6, err = hostAddrs(p4, p6, next)
	if err != nil {
		return 0, ip4, ip6, ErrPoolFull
	}
	return next, ip4, ip6, nil
}

// hostNumber returns the host number of ip4 in p4 and the parsed addresses, and checks that ip6 has the same host number in p6.
func hostNumber(p4, p6 netip.Prefix, ip4, ip6 string) (uint32, netip.Addr, netip.Addr, error) {
	a4, err4 := netip.ParseAddr(ip4)
	a6, err6 := netip.ParseAddr(ip6)
	if err4 != nil || err6 != nil || !a4.Is4() || !p4.Contains(a4) {
		return 0, a4, a6, reject("ip4 %q or ip6 %q invalid or outside the network", ip4, ip6)
	}
	b, base := a4.As4(), p4.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n -= uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	w4, w6, err := hostAddrs(p4, p6, n)
	if err != nil {
		return 0, a4, a6, err
	}
	if w4 != a4 || w6 != a6 {
		return 0, a4, a6, reject("ip6 %q does not have the host number of ip4 %q", ip6, ip4)
	}
	return n, a4, a6, nil
}

// allocateDeviceHost gives host number n to the device. It refuses an address that is held, or that was released
// and is not yet free at nowMs.
func allocateDeviceHost(ctx context.Context, a *apply, networkID string, n uint32, deviceID string, nowMs int64) error {
	if n < FirstDeviceHost {
		return reject("host number %d is for nodes", n)
	}
	var holder sql.NullString
	var reuse sql.NullInt64
	err := a.tx.QueryRowContext(ctx, `SELECT coalesce(device_id, node_id), reuse_after_ms FROM ip_allocations
		WHERE network_id = ? AND host_number = ?`, networkID, n).Scan(&holder, &reuse)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = a.tx.ExecContext(ctx, `INSERT INTO ip_allocations VALUES (?, ?, ?, NULL, NULL)`, networkID, n, deviceID)
		return err
	case err != nil:
		return err
	case holder.Valid:
		return reject("host number %d is in use", n)
	case reuse.Int64 > nowMs:
		return reject("host number %d is not free before %d (no early reuse)", n, reuse.Int64)
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE ip_allocations SET device_id = ?, reuse_after_ms = NULL
		WHERE network_id = ? AND host_number = ?`, deviceID, networkID, n)
	return err
}

package fsm

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// validRelativeName accepts a name relative to the zone: one or more DNS labels (plans/21).
func validRelativeName(s string) bool { return len(s) <= 200 && validZone(s) }

// putDNSRecord adds or replaces an admin record of the overlay zone (plans/21, question 89).
func (c *changeSet) putDNSRecord(ctx context.Context, o *raftv1.PutDNSRecord) error {
	if err := c.require(rolesAdmin, "PutDNSRecord"); err != nil {
		return err
	}
	name, value := o.GetName(), o.GetValue()
	parent, wildcard := wildcardParent(name)
	switch {
	case !ids.Valid(ids.DNSRecord, o.GetId()):
		return reject("DNS record ID %q invalid", o.GetId())
	case wildcard && !validWildcard(name):
		return reject("DNS name %q: a wildcard is *.<name>, relative to the zone", name)
	case !wildcard && !validRelativeName(name):
		return reject("DNS name %q: labels of a-z, 0-9 and -, relative to the zone", name)
	case o.GetTtlS() < 1 || o.GetTtlS() > 86400:
		return reject("TTL %d s: 1 to 86400", o.GetTtlS())
	}
	top := name[strings.LastIndexByte(name, '.')+1:] // the label below the zone (plan 56 §4)
	if err := k8sRecordLabelFree(ctx, c.tx, c.net.id, "the DNS name below the zone", top); err != nil {
		return err
	}
	if wildcard {
		if err := c.checkRecordWildcard(ctx, o.GetType(), parent, top); err != nil {
			return err
		}
	} else if over, err := wildcardOver(ctx, c.tx, c.net.id, name, "", true, false); err != nil {
		return err
	} else if over {
		return reject("the DNS name %q is the parent of the wildcard name of a Kubernetes Service, or below it", name)
	}
	// Plan 59 §3.6: an extra name of a Service with more labels.
	if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ?`, c.net.id, name); err != nil {
		return err
	} else if taken {
		return reject("the DNS name %q is the name of a Kubernetes Service", name)
	}
	// Plan 61 §6: a name of a service of a device, or below it.
	if taken, err := serviceNameTaken(ctx, c.tx, c.net.id, strings.TrimPrefix(name, "*."), "",
		strings.HasPrefix(name, "*.")); err != nil {
		return err
	} else if taken {
		return reject("the DNS name %q is the name of a service of a device, or below it", name)
	}
	switch o.GetType() {
	case "A", "AAAA":
		a, err := netip.ParseAddr(value)
		if err != nil || a.Zone() != "" || (o.GetType() == "A") != a.Is4() {
			return reject("%s record: %q is not an IPv%s address", o.GetType(), value, map[bool]string{true: "4", false: "6"}[o.GetType() == "A"])
		}
		value = a.String()
	case "CNAME":
		value = strings.TrimSuffix(value, ".")
		if !validZone(value) {
			return reject("CNAME record: %q is not a DNS name", o.GetValue())
		}
		var zone string
		if err := c.tx.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, c.net.id).Scan(&zone); err != nil {
			return err
		}
		if value == name+"."+zone {
			return reject("CNAME record: %q points to itself", name)
		}
	default:
		return reject("DNS record type %q (A, AAAA or CNAME)", o.GetType())
	}
	// A name has either one CNAME or address records (no mix).
	var others []string
	rows, err := c.tx.QueryContext(ctx, `SELECT type FROM dns_records WHERE network_id = ? AND name = ? AND id <> ?`,
		c.net.id, name, o.GetId())
	if err != nil {
		return err
	}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		others = append(others, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(others) > 0 && (o.GetType() == "CNAME" || strings.Contains(strings.Join(others, ","), "CNAME")) {
		return reject("DNS name %q: a CNAME can not be together with other records", name)
	}
	if dup, err := c.exists(ctx, `SELECT 1 FROM dns_records WHERE network_id = ? AND name = ? AND type = ? AND value = ?
		AND id <> ?`, c.net.id, name, o.GetType(), value, o.GetId()); err != nil {
		return err
	} else if dup {
		return reject("DNS record %s %s %s exists", name, o.GetType(), value)
	}
	return c.exec(ctx, `INSERT INTO dns_records (id, network_id, name, type, value, ttl_s, created_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, type = excluded.type, value = excluded.value,
			ttl_s = excluded.ttl_s`, o.GetId(), c.net.id, name, o.GetType(), value, o.GetTtlS(), c.now)
}

func (c *changeSet) deleteDNSRecord(ctx context.Context, o *raftv1.DeleteDNSRecord) error {
	if err := c.require(rolesAdmin, "DeleteDNSRecord"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM dns_records WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no DNS record %q", o.GetId())
	}
	return c.exec(ctx, `DELETE FROM dns_records WHERE id = ?`, o.GetId())
}

// dnsRecordBefore returns the record with the ID as a PutDNSRecord, or nil (for the undo operations).
func dnsRecordBefore(ctx context.Context, q Querier, id string) (*raftv1.PutDNSRecord, error) {
	r := &raftv1.PutDNSRecord{Id: id}
	err := q.QueryRowContext(ctx, `SELECT name, type, value, ttl_s FROM dns_records WHERE id = ?`, id).
		Scan(&r.Name, &r.Type, &r.Value, &r.TtlS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

package fsm

// The reads of the identified values of the reports (release 0.53, plan 65 §4, R-12, A2-06): the reader first commits
// a ticket (REPORT_READ) with the devices, the classes and the time range; each server node answers only to a ticket
// of the state. Without quorum there is no read. The users see the tickets that name their devices, for the retention
// of the audit log.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// MaxReportReadDevices is the most devices of a ticket (more: all devices).
const MaxReportReadDevices = 50

// ReportTicketLife is the time in which the server nodes answer to a ticket.
const ReportTicketLife = 5 * time.Minute

// ReportReaders are the roles that read the identified values of each class (plan 65 §4; the text of the grant names
// them).
var ReportReaders = map[string][]string{
	consent.ClassHealth:    {"owner", "admin", RoleDebugger},
	consent.ClassServices:  {"owner", "admin", RoleDebugger},
	consent.ClassPeerKinds: {RoleDebugger},
	consent.ClassPeers:     {"owner", "admin", "viewer"},
}

// ReportClassesOf returns the classes whose identified values a user with the roles reads.
func ReportClassesOf(roles []string) []string {
	var out []string
	for _, c := range consent.ReportingClasses {
		if slices.ContainsFunc(ReportReaders[c], func(r string) bool { return slices.Contains(roles, r) }) {
			out = append(out, c)
		}
	}
	return out
}

func applyReportRead(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportRead{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportRead")
	}
	now := p.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.ReportRead, p.GetId()):
		return reject("ReportRead: the ID %q", p.GetId())
	case len(p.GetOrigin()) > MaxDebugOrigin:
		return reject("ReportRead: the origin")
	case p.GetAll() == (len(p.GetDeviceIds()) > 0):
		return reject("ReportRead: devices or all")
	case len(p.GetDeviceIds()) > MaxReportReadDevices:
		return reject("ReportRead: %d devices (at most %d, else all)", len(p.GetDeviceIds()), MaxReportReadDevices)
	case len(p.GetClasses()) == 0:
		return reject("ReportRead: no class")
	case p.GetFromMs() < 0 || p.GetToMs() < p.GetFromMs():
		return reject("ReportRead: the time range")
	}
	sess := &signv1.Session{}
	if err := proto.Unmarshal(p.GetSession().GetBody(), sess); err != nil {
		return reject("malformed session")
	}
	if err := verifySession(ctx, a, p.GetSession(), sess.GetUserId(), sess.GetDeviceId(), now, false); err != nil {
		return err
	}
	roles, err := column(ctx, a.tx, `SELECT r.role FROM acting_roles r JOIN users u ON u.id = r.user_id
		WHERE r.user_id = ? AND u.state = 'active'`, sess.GetUserId())
	if err != nil {
		return err
	}
	readable := ReportClassesOf(roles)
	for i, c := range p.GetClasses() {
		if !slices.Contains(readable, c) || (i > 0 && slices.Index(consent.ReportingClasses, p.GetClasses()[i-1]) >=
			slices.Index(consent.ReportingClasses, c)) {
			return reject("ReportRead: the user can not read the identified values of the class %q", c)
		}
	}
	for i, d := range p.GetDeviceIds() {
		if i > 0 && p.GetDeviceIds()[i-1] >= d {
			return reject("ReportRead: the devices are not sorted")
		}
		if ok, err := existsTx(ctx, a, `SELECT 1 FROM devices WHERE id = ? AND network_id = ?`, d, net.id); err != nil {
			return err
		} else if !ok {
			return reject("ReportRead: no device %s", d)
		}
	}
	if ok, err := existsTx(ctx, a, `SELECT 1 FROM report_reads WHERE id = ?`, p.GetId()); err != nil {
		return err
	} else if ok {
		return reject("ReportRead: the ticket %s exists", p.GetId())
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO report_reads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, p.GetId(), net.id,
		sess.GetUserId(), p.GetOrigin(), p.GetAll(), strings.Join(p.GetClasses(), ","), p.GetFromMs(), p.GetToMs(),
		now); err != nil {
		return err
	}
	for _, d := range p.GetDeviceIds() {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO report_read_devices VALUES (?, ?)`, p.GetId(), d); err != nil {
			return err
		}
	}
	// The tickets stay for the retention of the audit log (the users see them).
	retention, err := auditRetention(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if _, err = a.tx.ExecContext(ctx, `DELETE FROM report_reads WHERE network_id = ? AND created_ms < ?`, net.id,
		now-retention); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `DELETE FROM report_read_devices WHERE read_id NOT IN (SELECT id FROM report_reads)`)
	return err
}

// ReportTicket is a ticket of a read (plan 65 §4).
type ReportTicket struct {
	ID, UserID, Origin string
	All                bool
	DeviceIDs, Classes []string
	FromMs, ToMs       int64
	CreatedMs          int64
}

// ReportTicketOf returns the ticket (nil: none).
func ReportTicketOf(ctx context.Context, q querier, id string) (*ReportTicket, error) {
	t := &ReportTicket{ID: id}
	var classes string
	err := q.QueryRowContext(ctx, `SELECT user_id, origin, all_devices, classes, from_ms, to_ms, created_ms
		FROM report_reads WHERE id = ?`, id).Scan(&t.UserID, &t.Origin, &t.All, &classes, &t.FromMs, &t.ToMs, &t.CreatedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.Classes = strings.Split(classes, ",")
	if t.DeviceIDs, err = column(ctx, q, `SELECT device_id FROM report_read_devices WHERE read_id = ? ORDER BY device_id`,
		id); err != nil {
		return nil, err
	}
	return t, nil
}

// OwnReportReads returns the tickets that name a device of the user (or all devices), the newest first, with the
// login of the reader and the names of the own devices in the ticket.
func OwnReportReads(ctx context.Context, q querier, userID string) ([]ReportReadOfUser, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.id, coalesce(u.login, r.user_id), r.origin, r.all_devices, r.classes,
		r.from_ms, r.to_ms, r.created_ms FROM report_reads r LEFT JOIN users u ON u.id = r.user_id
		WHERE (r.all_devices = 1 AND EXISTS (SELECT 1 FROM devices d WHERE d.owner_user_id = ?1
			AND d.created_ms <= r.created_ms))
		OR EXISTS (SELECT 1 FROM report_read_devices rd JOIN devices d ON d.id = rd.device_id
			WHERE rd.read_id = r.id AND d.owner_user_id = ?1)
		ORDER BY r.created_ms DESC, r.id`, userID)
	if err != nil {
		return nil, err
	}
	var out []ReportReadOfUser
	for rows.Next() {
		var r ReportReadOfUser
		var all bool
		var classes string
		if err := rows.Scan(&r.ID, &r.Reader, &r.Origin, &all, &classes, &r.FromMs, &r.ToMs, &r.TimeMs); err != nil {
			rows.Close()
			return nil, err
		}
		r.Classes = strings.Split(classes, ",")
		r.all = all
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		query := `SELECT d.name FROM report_read_devices rd JOIN devices d ON d.id = rd.device_id
			WHERE rd.read_id = ? AND d.owner_user_id = ? ORDER BY d.name`
		args := []any{out[i].ID, userID}
		if out[i].all { // the devices of the user at the time of the read
			query, args = `SELECT name FROM devices WHERE owner_user_id = ? AND created_ms <= ? ORDER BY name`,
				[]any{userID, out[i].TimeMs}
		}
		if out[i].Devices, err = column(ctx, q, query, args...); err != nil {
			return nil, fmt.Errorf("the devices of read %s: %w", out[i].ID, err)
		}
	}
	return out, nil
}

// ReportReadOfUser is a read of the identified values of the devices of a user.
type ReportReadOfUser struct {
	ID, Reader, Origin string
	Devices, Classes   []string
	FromMs, ToMs       int64
	TimeMs             int64
	all                bool
}

// ReportReaderNow is a person who can read identified values now, with the classes (plan 65 §7, "The persons").
type ReportReaderNow struct {
	Login   string
	Classes []string
}

// ReportReadersNow returns the active users whose roles read identified values now, by login.
func ReportReadersNow(ctx context.Context, q querier) ([]ReportReaderNow, error) {
	// S-510 (SR-2026-12-23): the roles that act, as the check of a read (a pending or lapsed role reads nothing).
	rows, err := q.QueryContext(ctx, `SELECT u.login, r.role FROM users u JOIN acting_roles r ON r.user_id = u.id
		WHERE u.deleted_ms IS NULL AND u.state = 'active' ORDER BY u.login, r.role`)
	if err != nil {
		return nil, err
	}
	roles := map[string][]string{}
	var logins []string
	for rows.Next() {
		var login, role string
		if err := rows.Scan(&login, &role); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := roles[login]; !ok {
			logins = append(logins, login)
		}
		roles[login] = append(roles[login], role)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []ReportReaderNow
	for _, l := range logins {
		if c := ReportClassesOf(roles[l]); len(c) > 0 {
			out = append(out, ReportReaderNow{Login: l, Classes: c})
		}
	}
	return out, nil
}

// DeviceReportRead is the newest read of one reader that names a device, with all classes of the reader since the
// time (plan 65 §4: the notification of the device, one for each reader).
type DeviceReportRead struct {
	TimeMs  int64
	Classes []string
}

// DeviceReportReads returns the reads since sinceMs that name the device (or all devices, when the device existed),
// one for each reader, the newest first.
func DeviceReportReads(ctx context.Context, q querier, deviceID string, sinceMs int64) ([]DeviceReportRead, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.user_id, r.classes, r.created_ms FROM report_reads r
		WHERE r.created_ms >= ?2 AND ((r.all_devices = 1 AND EXISTS (SELECT 1 FROM devices d WHERE d.id = ?1
			AND d.created_ms <= r.created_ms))
		OR EXISTS (SELECT 1 FROM report_read_devices rd WHERE rd.read_id = r.id AND rd.device_id = ?1))
		ORDER BY r.created_ms DESC, r.id`, deviceID, sinceMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	at := map[string]int{}
	var out []DeviceReportRead
	for rows.Next() {
		var user, classes string
		var ms int64
		if err := rows.Scan(&user, &classes, &ms); err != nil {
			return nil, err
		}
		i, ok := at[user]
		if !ok {
			i = len(out)
			at[user] = i
			out = append(out, DeviceReportRead{TimeMs: ms})
		}
		for _, c := range strings.Split(classes, ",") {
			if c != "" && !slices.Contains(out[i].Classes, c) {
				out[i].Classes = append(out[i].Classes, c)
			}
		}
	}
	return out, rows.Err()
}

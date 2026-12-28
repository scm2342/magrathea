package server

// The readers of the reports (release 0.53, plan 65 §4, §7; R-12, R-13, R-15, A2-06). The statistics come from the
// closed windows of the state. A read of identified values first commits a ticket (REPORT_READ, the audit); then the
// client asks each server node with the ticket, and a node answers only to a ticket of the caller in the state, for its
// devices and classes, and (an MCP session) only for the values of a version that permits MCP. Each user reads the
// values of the own devices and the reads of them.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const (
	auditReportRead       = "reports.read"       // a read of identified values (the ticket)
	auditReportStatistics = "reports.statistics" // the first read of the statistics of a reader on a day
	auditReportsMissing   = "reports.missing"    // the devices without reports of a day (A2-20)
	// maxStoredReports is the most values of one node in an answer (the newest).
	maxStoredReports = 5000 // admin.MaxStoredReports names it in the notice of the frontends
)

// statisticsRoles read the statistics: owners and admins; viewers when the version permits it.
var statisticsRoles = []string{"owner", "admin", "viewer"}

// reportReaderRoles are the roles that can read a class of identified values.
var reportReaderRoles = []string{"owner", "admin", "viewer", fsm.RoleDebugger}

// cleanOrigin cleans and shortens the name of the client.
func cleanOrigin(o string) string {
	o = textsafe.Clean(o)
	for len(o) > fsm.MaxDebugOrigin {
		_, n := utf8.DecodeLastRuneInString(o)
		o = o[:len(o)-n]
	}
	return o
}

// rolesOf returns the acting roles of a user.
func (s *Server) rolesOf(ctx context.Context, user string) ([]string, error) {
	return column(ctx, s.cfg.State, `SELECT r.role FROM acting_roles r JOIN users u ON u.id = r.user_id
		WHERE r.user_id = ? AND u.state = 'active'`, user)
}

// reportVersion is a version of the reporting grant.
type reportVersion struct {
	version uint32
	limits  *signv1.ReportingGrant
}

// reportVersions returns the versions of the reporting grants by their hash.
func (s *Server) reportVersions(ctx context.Context) (map[string]reportVersion, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT v.hash, v.version, v.limits FROM document_versions v
		JOIN documents d ON d.id = v.document_id WHERE d.type = ?`, consent.TypeReporting)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]reportVersion{}
	for rows.Next() {
		var hash, raw []byte
		var v reportVersion
		if err := rows.Scan(&hash, &v.version, &raw); err != nil {
			return nil, err
		}
		v.limits = &signv1.ReportingGrant{}
		if err := proto.Unmarshal(raw, v.limits); err != nil {
			return nil, err
		}
		out[string(hash)] = v
	}
	return out, rows.Err()
}

// ListReportWindows returns the statistics (plan 65 §4): owners and admins, viewers only of a version that permits it,
// an MCP session only of a version that permits MCP. The first read of a reader on a day is an audit event.
func (a *adminService) ListReportWindows(ctx context.Context, req *connect.Request[apiv1.ListReportWindowsRequest]) (*connect.Response[apiv1.ListReportWindowsResponse], error) {
	s := a.s
	user, err := s.caller(ctx, statisticsRoles)
	if err != nil {
		return nil, err
	}
	roles, err := s.rolesOf(ctx, user)
	if err != nil {
		return nil, err
	}
	full := slices.Contains(roles, "owner") || slices.Contains(roles, "admin")
	origin := cleanOrigin(req.Msg.GetOrigin())
	// S-504 (SR-2026-12-23): a rate limit for each reader, before the audit event.
	if wait := s.limits.reportStats.Allow(user, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("reports").Inc()
		return nil, tooMany(wait)
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	versions, err := s.reportVersions(ctx)
	if err != nil {
		return nil, err
	}
	wins, err := fsm.ReportWindows(ctx, s.cfg.State, n.id, req.Msg.GetFromDayMs(), s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListReportWindowsResponse{}
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT id FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL`,
		n.id, consent.TypeReporting).Scan(&resp.DocumentId)
	for _, w := range wins {
		v, ok := versions[string(w.VersionHash)]
		if !ok || (!full && !v.limits.GetViewers()) || (origin != "" && !v.limits.GetMcp()) {
			continue
		}
		resp.Windows = append(resp.Windows, &apiv1.ReportWindowView{DayMs: w.DayMs, Version: v.version, Class: w.Class})
	}
	day := time.UnixMilli(s.cfg.Now().UnixMilli()).UTC().Format(time.DateOnly)
	s.reports.mu.Lock()
	if s.reports.statReads == nil || s.reports.statDay != day {
		s.reports.statReads, s.reports.statDay = map[string]bool{}, day
	}
	// S-504: the key is the reader and "MCP or not", not the origin (a field of the request); the origin of the first
	// read is in the details.
	key := user + "|" + strconv.FormatBool(origin != "")
	first := !s.reports.statReads[key]
	s.reports.statReads[key] = true
	s.reports.mu.Unlock()
	if first {
		details := map[string]any{"day": day}
		if origin != "" {
			details["origin"] = origin
		}
		s.audit(ctx, user, auditReportStatistics, "", details)
	}
	return connect.NewResponse(resp), nil
}

// activeNodes returns the IDs of the active server nodes.
func (s *Server) activeNodes(ctx context.Context) ([]string, error) {
	return column(ctx, s.cfg.State, `SELECT id FROM nodes WHERE state = 'active' ORDER BY id`)
}

// StartReportRead commits the ticket of a read of identified values (plan 65 §4): the devices (at most 50, or all),
// the classes that the reader can read, the time range. Without quorum there is no ticket and no read.
func (a *adminService) StartReportRead(ctx context.Context, req *connect.Request[apiv1.StartReportReadRequest]) (*connect.Response[apiv1.StartReportReadResponse], error) {
	s := a.s
	user, err := s.caller(ctx, reportReaderRoles)
	if err != nil {
		return nil, err
	}
	signed, err := signedSessionFrom(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := s.rolesOf(ctx, user)
	if err != nil {
		return nil, err
	}
	m := req.Msg
	readable := fsm.ReportClassesOf(roles)
	classes := readable
	if len(m.GetClasses()) > 0 {
		classes = nil
		for _, c := range consent.ReportingClasses {
			if !slices.Contains(m.GetClasses(), c) {
				continue
			}
			if !slices.Contains(readable, c) {
				return nil, connect.NewError(connect.CodePermissionDenied,
					fmt.Errorf("your roles do not read the identified values of the class %s", c))
			}
			classes = append(classes, c)
		}
		for _, c := range m.GetClasses() {
			if !slices.Contains(consent.ReportingClasses, c) {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("the class %q (%s)", c,
					strings.Join(consent.ReportingClasses, ", ")))
			}
		}
	}
	if len(classes) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("your roles read no identified values"))
	}
	if m.GetAll() == (len(m.GetDevices()) > 0) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("name the devices, or all"))
	}
	if len(m.GetDevices()) > fsm.MaxReportReadDevices {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("at most %d devices; else all",
			fsm.MaxReportReadDevices))
	}
	var devices []string
	for _, name := range m.GetDevices() {
		var id string
		err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE name = ? AND state <> 'revoked'`, name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no device %q", name))
		}
		if err != nil {
			return nil, err
		}
		if !slices.Contains(devices, id) {
			devices = append(devices, id)
		}
	}
	slices.Sort(devices)
	now := s.cfg.Now()
	to := m.GetToMs()
	if to == 0 {
		to = now.UnixMilli()
	}
	if m.GetFromMs() < 0 || to < m.GetFromMs() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the time range"))
	}
	if wait := s.limits.reportRead.Allow(user, now); wait > 0 {
		s.metrics.limited.WithLabelValues("reports").Inc()
		return nil, tooMany(wait)
	}
	id, err := ids.New(ids.ReportRead, now)
	if err != nil {
		return nil, err
	}
	origin := cleanOrigin(m.GetOrigin())
	if origin != "" { // S-501 (SR-2026-12-23): an MCP session only when a version permits MCP (R-13), before the ticket
		versions, err := s.reportVersions(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(slices.Collect(maps.Values(versions)), func(v reportVersion) bool {
			return v.limits.GetMcp()
		}) {
			err := connect.NewError(connect.CodeFailedPrecondition, errors.New("no version of the reporting grant "+
				"permits the reads of an MCP session (the setting mcp of the grant)"))
			s.audit(ctx, user, auditReportRead, "MCP", map[string]any{"origin": origin, "refused": err.Error()})
			return nil, err
		}
	}
	t := &raftv1.ReportRead{Id: id, Session: signed, DeviceIds: devices, All: m.GetAll(), Classes: classes,
		FromMs: m.GetFromMs(), ToMs: to, Origin: origin, TimeMs: now.UnixMilli()}
	details := map[string]any{"ticket": id, "classes": classes, "from_ms": m.GetFromMs(), "to_ms": to}
	if origin != "" {
		details["origin"] = origin
	}
	target := "all devices"
	if !m.GetAll() {
		details["devices"] = devices
		target = fmt.Sprintf("%d devices", len(devices))
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_READ, t); err != nil {
		details["refused"] = err.Error()
		s.audit(ctx, user, auditReportRead, target, details)
		return nil, err
	}
	s.audit(ctx, user, auditReportRead, target, details)
	nodes, err := s.activeNodes(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.StartReportReadResponse{Ticket: id, Classes: classes, Nodes: nodes}), nil
}

// GetDeviceReports returns the identified values of the store of this node: for a ticket of the caller (at most
// fsm.ReportTicketLife old), or (no ticket) of the own devices of the caller.
func (a *adminService) GetDeviceReports(ctx context.Context, req *connect.Request[apiv1.GetDeviceReportsRequest]) (*connect.Response[apiv1.GetDeviceReportsResponse], error) {
	s := a.s
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	user := sess.GetUserId()
	var devices []string // nil: all
	var classes []string
	var from, to int64
	mcp := false
	if ticket := req.Msg.GetTicket(); ticket != "" {
		t, err := fsm.ReportTicketOf(ctx, s.cfg.State, ticket)
		if err != nil {
			return nil, err
		}
		if t == nil || t.UserID != user || s.cfg.Now().UnixMilli()-t.CreatedMs > fsm.ReportTicketLife.Milliseconds() {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("no open ticket of this user"))
		}
		if !t.All {
			devices = t.DeviceIDs
		}
		classes, from, to, mcp = t.Classes, t.FromMs, t.ToMs, t.Origin != ""
	} else {
		if devices, err = column(ctx, s.cfg.State, `SELECT id FROM devices WHERE owner_user_id = ?`, user); err != nil {
			return nil, err
		}
		if len(devices) == 0 {
			return connect.NewResponse(&apiv1.GetDeviceReportsResponse{NodeId: s.cfg.NodeID}), nil
		}
		classes, to = consent.ReportingClasses, s.cfg.Now().UnixMilli()
	}
	versions, err := s.reportVersions(ctx)
	if err != nil {
		return nil, err
	}
	// S-503 (SR-2026-12-23): not a value after its retention, also before the next deletion step.
	rows, err := s.cfg.Local.QueryContext(ctx, `SELECT device_id, class, received_ms, version_hash, payload
		FROM local_reports WHERE received_ms >= ? AND received_ms <= ? AND received_ms + retention_ms > ?
		ORDER BY received_ms DESC`, from, to, s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.GetDeviceReportsResponse{NodeId: s.cfg.NodeID}
	for rows.Next() {
		if len(resp.Reports) == maxStoredReports { // S-512 (SR-2026-12-23): more values than one answer
			resp.Truncated = true
			break
		}
		r := &apiv1.StoredReport{}
		var hash, payload []byte
		if err := rows.Scan(&r.DeviceId, &r.Class, &r.ReceivedMs, &hash, &payload); err != nil {
			return nil, err
		}
		v, ok := versions[string(hash)]
		switch {
		case devices != nil && !slices.Contains(devices, r.DeviceId), !slices.Contains(classes, r.Class), !ok:
			continue
		case mcp && !v.limits.GetMcp(): // R-13: the version under which the device sent it
			continue
		}
		r.Version = v.version
		r.Report = &signv1.DeviceReport{}
		if err := proto.Unmarshal(payload, r.Report); err != nil {
			continue
		}
		resp.Reports = append(resp.Reports, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, r := range resp.Reports {
		if _, ok := names[r.DeviceId]; !ok {
			var name string
			_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, r.DeviceId).Scan(&name)
			names[r.DeviceId] = name
		}
		r.Device = names[r.DeviceId]
	}
	return connect.NewResponse(resp), nil
}

// ListOwnReports returns the reads of the identified values of the own devices of the caller (plan 65 §7) and the
// server nodes to ask for the values.
func (a *adminService) ListOwnReports(ctx context.Context, _ *connect.Request[apiv1.ListOwnReportsRequest]) (*connect.Response[apiv1.ListOwnReportsResponse], error) {
	s := a.s
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	reads, err := fsm.OwnReportReads(ctx, s.cfg.State, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListOwnReportsResponse{}
	for _, r := range reads {
		resp.Reads = append(resp.Reads, &apiv1.ReportReadView{Ticket: r.ID, Reader: r.Reader, Origin: r.Origin,
			Devices: r.Devices, Classes: r.Classes, FromMs: r.FromMs, ToMs: r.ToMs, TimeMs: r.TimeMs})
	}
	// S-518: the logins of the readers only for a user whose device has the reporting grant.
	applies, err := fsm.ReportingApplies(ctx, s.cfg.State, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	if applies {
		readers, err := fsm.ReportReadersNow(ctx, s.cfg.State)
		if err != nil {
			return nil, err
		}
		for _, r := range readers {
			resp.Readers = append(resp.Readers, &apiv1.ReportReaderView{Login: r.Login, Classes: r.Classes})
		}
	}
	if resp.Nodes, err = s.activeNodes(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

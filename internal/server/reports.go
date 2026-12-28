package server

// The reports of the devices (release 0.53, plan 65 §3.4, §3.6, ADR-0096). The node of the long-poll checks each
// report against the version of the reporting grant that the state has as accepted for the device: the hash, the
// classes and levels, the size, the sequence number and the rate. It keeps the identified values in its local
// database (not in the Raft log, the snapshots or the backups), and sends the anonymous ones to the leader, which
// keeps the open window of the day in memory and submits only the cells that the minimum group size permits. No log
// line of this file has a value of a report together with a device.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/reports"
)

// The budgets of the store of the reports (plan 65 §3.6).
const (
	// reportDeviceBudget is the most bytes of the identified values of one device in 24 hours.
	reportDeviceBudget = 4 << 20
	// reportStoreBudget is the most bytes of all identified values of this node; then the oldest go.
	reportStoreBudget = 512 << 20
	// reportPruneEvery is the time between two deletion steps.
	reportPruneEvery = 10 * time.Minute
)

// reportState is the state of the reports in memory.
type reportState struct {
	mu       sync.Mutex
	last     map[string]time.Time // device|level -> the last report that this node took (the rate)
	windows  openWindows          // the open windows, one for each version (only on the leader; S-486)
	prunedAt time.Time
	forward  func(ctx context.Context, leader string, body []byte) error
	// statReads: the readers of the statistics on statDay (the first read is an audit event).
	statReads map[string]bool
	statDay   string
	// The missing reports (A2-20, on the leader): the connected devices and the start of the connection, the devices
	// without a report on missingDay.
	online     map[string]int64
	missing    map[string]bool
	missingDay int64
}

// SetForwardReport sets the call that sends an anonymous report to the leader (cluster.Dialer.ForwardReport).
func (s *Server) SetForwardReport(f func(ctx context.Context, leader string, body []byte) error) {
	s.reports.mu.Lock()
	s.reports.forward = f
	s.reports.mu.Unlock()
}

// reportsOn reports whether this node takes reports (the gates).
func (s *Server) reportsOn(ctx context.Context) bool {
	on, err := fsm.ReportingOn(ctx, s.cfg.State)
	return err == nil && on
}

// errReport is a report that this node does not take; the device gets no error (a hint, not a decision: ADR-0014).
var errReport = errors.New("the report is refused")

// takeReports takes the reports of a device from its long-poll. It returns the number of the reports that it took.
func (s *Server) takeReports(ctx context.Context, deviceID string, rs []*signv1.DeviceReport) int {
	if len(rs) == 0 {
		return 0
	}
	if len(rs) > 2 {
		rs = rs[:2] // one identified and one anonymous report
	}
	now := s.cfg.Now()
	acc, err := fsm.DeviceReporting(ctx, s.cfg.State, deviceID, now.UnixMilli())
	if err != nil || acc == nil {
		s.metrics.report("refused")
		return 0
	}
	n := 0
	for _, r := range rs {
		if err := s.takeReport(ctx, deviceID, acc, r, now); err != nil {
			s.metrics.report("refused")
			if !errors.Is(err, errReport) {
				s.log.Warn("reports: take a report", "error", err) // without the values (§3.6)
			}
			continue
		}
		s.metrics.report("taken")
		n++
	}
	return n
}

func (s *Server) takeReport(ctx context.Context, deviceID string, acc *fsm.ReportingAcceptance, r *signv1.DeviceReport,
	now time.Time) error {
	if !slices.Equal(r.GetVersionHash(), acc.Hash) { // S2-14: only the version that the state has as accepted
		return errReport
	}
	if err := reports.Check(r, acc.Limits); err != nil {
		return errReport
	}
	r = s.knownServices(ctx, r)
	// The rate (R-10): one report of each level in half the interval of the version.
	key := deviceID + "|" + r.GetLevel()
	half := time.Duration(acc.Limits.GetIntervalMs()) * time.Millisecond / 2
	s.reports.mu.Lock()
	if s.reports.last == nil {
		s.reports.last = map[string]time.Time{}
	}
	prev, had := s.reports.last[key]
	if had && now.Sub(prev) < half {
		s.reports.mu.Unlock()
		return errReport
	}
	s.reports.last[key] = now // reserved; a refusal below gives the place back
	s.reports.mu.Unlock()
	taken := false
	defer func() {
		if taken {
			return
		}
		s.reports.mu.Lock()
		if had {
			s.reports.last[key] = prev
		} else {
			delete(s.reports.last, key)
		}
		s.reports.mu.Unlock()
	}()
	// The sequence number: newer than the last one that this node took.
	var last sql.NullInt64
	if err := s.cfg.Local.QueryRowContext(ctx, `SELECT seq FROM local_report_seq WHERE device_id = ?`, deviceID).
		Scan(&last); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if last.Valid && r.GetSeq() <= uint64(last.Int64) { // #nosec G115 -- written from a uint64 below
		return errReport
	}
	if r.GetSeq() > 1<<62 {
		return errReport
	}
	if _, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_report_seq VALUES (?, ?)
		ON CONFLICT (device_id) DO UPDATE SET seq = excluded.seq`, deviceID, int64(r.GetSeq())); err != nil { // #nosec G115 -- checked above
		return err
	}
	taken = true // the sequence number is used: also a failure below counts for the rate
	if r.GetLevel() == consent.LevelAnonymous {
		member := acc.UserID
		if member == "" { // a service device counts as one member of the group (plan 65 §3.5)
			member = "device:" + deviceID
		}
		return s.forwardReport(ctx, member, r)
	}
	return s.storeReport(ctx, deviceID, acc, r, now)
}

// knownServices drops each cell of the class services whose host is not in the state (S-498, SR-2026-12-23; plan 65
// §3.1: the node drops an ID that the state does not have): invented IDs do not grow the store of the node or the
// window of the leader. A server node: active; a service: in the state; the other kinds: a device that is not revoked.
func (s *Server) knownServices(ctx context.Context, r *signv1.DeviceReport) *signv1.DeviceReport {
	if len(r.GetServices()) == 0 {
		return r
	}
	var out []*signv1.ReportCell
	for _, c := range r.GetServices() {
		kind, id, _ := strings.Cut(c.GetTarget(), ":")
		query := `SELECT 1 FROM devices WHERE id = ? AND state <> 'revoked'`
		switch kind {
		case reports.KindServerNode:
			query = `SELECT 1 FROM nodes WHERE id = ? AND state = 'active'`
		case reports.KindService:
			query = `SELECT 1 FROM services WHERE id = ?`
		}
		var one int
		if s.cfg.State.QueryRowContext(ctx, query, id).Scan(&one) == nil {
			out = append(out, c)
		}
	}
	if len(out) == len(r.GetServices()) {
		return r
	}
	r = proto.CloneOf(r)
	r.Services = out
	return r
}

// storeReport keeps the identified values, one row for each class, within the budgets.
func (s *Server) storeReport(ctx context.Context, deviceID string, acc *fsm.ReportingAcceptance, r *signv1.DeviceReport,
	now time.Time) error {
	if peers := r.GetPeers(); len(peers) > 0 { // the server node sets the ID of each peer, and drops the others
		snap, err := s.config(ctx)
		if err != nil {
			return err
		}
		var out []*signv1.ReportCell
		for _, c := range peers {
			// S-519: only a peer that the policy gives to the device (plan 65 §3.1).
			if id := s.hostID(ctx, c.GetTarget()); id != "" && id != deviceID && snap.related(deviceID, id) {
				out = append(out, &signv1.ReportCell{Target: id, Times: c.GetTimes()})
			}
		}
		slices.SortFunc(out, func(a, b *signv1.ReportCell) int {
			if a.GetTarget() < b.GetTarget() {
				return -1
			}
			return 1
		})
		r = proto.CloneOf(r)
		r.Peers = out
	}
	var used int64
	if err := s.cfg.Local.QueryRowContext(ctx, `SELECT coalesce(sum(length(payload)), 0) FROM local_reports
		WHERE device_id = ? AND received_ms > ?`, deviceID, now.Add(-24*time.Hour).UnixMilli()).Scan(&used); err != nil {
		return err
	}
	if used+int64(proto.Size(r)) > reportDeviceBudget {
		s.log.Warn("reports: the budget of a device for 24 hours is full: its reports are dropped", "device", deviceID)
		return errReport
	}
	tx, err := s.cfg.Local.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, class := range reports.Classes(r) {
		one := &signv1.DeviceReport{VersionHash: r.GetVersionHash(), Seq: r.GetSeq(), Level: r.GetLevel()}
		switch class {
		case consent.ClassHealth:
			one.Health = r.GetHealth()
		case consent.ClassServices:
			one.Services = r.GetServices()
		case consent.ClassPeerKinds:
			one.PeerKinds = r.GetPeerKinds()
		case consent.ClassPeers:
			one.Peers = r.GetPeers()
		}
		payload, err := proto.Marshal(one)
		if err != nil {
			return err
		}
		retention := consent.ReportingClassOf(acc.Limits, class).GetRetentionMs()
		if _, err := tx.ExecContext(ctx, `INSERT INTO local_reports VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, deviceID, acc.UserID,
			acc.DocumentID, acc.Hash, class, now.UnixMilli(), retention, payload); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.keepStoreBudget(ctx)
}

// keepStoreBudget deletes the oldest values when the store of this node is larger than its budget (the work of the
// cluster never stops), with a warning in the log.
func (s *Server) keepStoreBudget(ctx context.Context) error {
	var total int64
	if err := s.cfg.Local.QueryRowContext(ctx, `SELECT coalesce(sum(length(payload)), 0) FROM local_reports`).
		Scan(&total); err != nil {
		return err
	}
	if total <= reportStoreBudget {
		return nil
	}
	s.log.Warn("reports: the store of this node is full: the oldest values are deleted", "bytes", total,
		"budget", reportStoreBudget)
	s.metrics.report("store-full")
	_, err := s.cfg.Local.ExecContext(ctx, `DELETE FROM local_reports WHERE rowid IN (SELECT rowid FROM local_reports
		ORDER BY received_ms LIMIT (SELECT count(*) / 10 + 1 FROM local_reports))`)
	return err
}

// forwardReport sends an anonymous report to the leader (or adds it, on the leader). Nothing of it stays on this node.
func (s *Server) forwardReport(ctx context.Context, userID string, r *signv1.DeviceReport) error {
	m, ok := s.cfg.Raft.(membership)
	if !ok {
		return s.addToWindow(ctx, userID, r)
	}
	leader := m.Leader()
	switch leader {
	case "":
		return errReport // no leader: the report is lost (A2-01)
	case s.cfg.NodeID:
		return s.addToWindow(ctx, userID, r)
	}
	body, err := proto.Marshal(&raftv1.ForwardReport{UserId: userID, Report: r})
	if err != nil {
		return err
	}
	s.reports.mu.Lock()
	f := s.reports.forward
	s.reports.mu.Unlock()
	if f == nil {
		return errReport
	}
	fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := f(fctx, leader, body); err != nil {
		return fmt.Errorf("forward an anonymous report to the leader: %w", err)
	}
	return nil
}

// TakeForwardedReport takes an anonymous report of another node (cluster.Mux.ServeReport): only on the leader, and
// only a report that the version of its hash permits.
func (s *Server) TakeForwardedReport(ctx context.Context, body []byte) bool {
	if m, ok := s.cfg.Raft.(membership); ok && m.Leader() != s.cfg.NodeID {
		return false
	}
	f := &raftv1.ForwardReport{}
	if proto.Unmarshal(body, f) != nil || f.GetUserId() == "" || len(f.GetUserId()) > 64 {
		return false
	}
	return s.addToWindow(ctx, f.GetUserId(), f.GetReport()) == nil
}

// addToWindow adds an anonymous report to the open window of its version on the leader. A report of a new day closes
// the window of the day before (S-486: another version does not close it).
func (s *Server) addToWindow(ctx context.Context, userID string, r *signv1.DeviceReport) error {
	if r.GetLevel() != consent.LevelAnonymous {
		return errReport
	}
	docID, limits, err := s.reportingVersion(ctx, r.GetVersionHash())
	if err != nil || limits == nil {
		return errReport
	}
	if err := reports.Check(r, limits); err != nil {
		return errReport
	}
	day := reports.DayOf(s.cfg.Now())
	s.reports.mu.Lock()
	closed := s.reports.windows.add(day, docID, limits.GetMinGroup(), userID, r)
	s.reports.mu.Unlock()
	for _, o := range closed {
		go s.submitWindow(context.WithoutCancel(ctx), o.w, o.minGroup)
	}
	return nil
}

// reportingVersion returns the document and the limits of the version of a reporting grant with the hash (nil: none).
func (s *Server) reportingVersion(ctx context.Context, hash []byte) (string, *signv1.ReportingGrant, error) {
	var id string
	var raw []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT d.id, v.limits FROM document_versions v
		JOIN documents d ON d.id = v.document_id WHERE d.type = ? AND v.hash = ?`, consent.TypeReporting, hash).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	g := &signv1.ReportingGrant{}
	if err := proto.Unmarshal(raw, g); err != nil {
		return "", nil, err
	}
	return id, g, nil
}

// submitWindow submits the shown cells of a closed window (REPORT_WINDOW). A failure loses the window: the frontends
// say "no data for this day" (A2-01).
func (s *Server) submitWindow(ctx context.Context, w *reports.Window, minGroup uint32) {
	if w.Empty() {
		return
	}
	out := w.Close(int(minGroup))
	if len(out.GetClasses()) == 0 {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.submitNode(sctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, out); err != nil {
		s.log.Warn("reports: submit the window of a day", "day", time.UnixMilli(w.DayMs).UTC().Format(time.DateOnly),
			"error", err)
	}
}

// ReportStep is the step of the reports of each node (servernode, each minute): the leader closes the window of a
// past day; each node deletes the identified values after their retention or the end of the grant (plan 65 §3.6,
// §4.1).
func (s *Server) ReportStep(ctx context.Context, leader bool) error {
	now := s.cfg.Now()
	s.reports.mu.Lock()
	before := reports.DayOf(now)
	if !leader {
		before = 0 // all
	}
	closed := s.reports.windows.closeBefore(before)
	prune := now.Sub(s.reports.prunedAt) >= reportPruneEvery
	if prune {
		s.reports.prunedAt = now
	}
	s.reports.mu.Unlock()
	if leader { // a node that is not the leader any more drops its windows
		for _, o := range closed {
			s.submitWindow(ctx, o.w, o.minGroup)
		}
	}
	if !prune {
		return nil
	}
	if leader {
		if err := s.missingStep(ctx, now); err != nil {
			s.log.Warn("reports: the missing reports", "error", err)
		}
	} else {
		s.reports.mu.Lock()
		s.reports.online, s.reports.missing, s.reports.missingDay = nil, nil, 0
		s.reports.mu.Unlock()
	}
	return s.PruneReports(ctx)
}

// maxMissingAlerts is the most devices in the alerts of one day.
const maxMissingAlerts = 100

// missingStep (plan 65 §3.4, A2-20; the leader, every 10 minutes): a device that is connected without a break for more
// than 3 intervals of its accepted version, and whose last report is older than 3 intervals, is missing. After the
// end of the UTC day the leader records an alert for each missing device of the day (the webhook sends them in one
// post with the count) and one audit event with the IDs. No restriction: a hint, not a proof (S2-17). It needs the
// view of the connected devices.
func (s *Server) missingStep(ctx context.Context, now time.Time) error {
	if on, err := fsm.ReportingOn(ctx, s.cfg.State); err != nil || !on {
		return err
	}
	type row struct {
		id     string
		report int64
	}
	var rows []row
	q, err := s.cfg.State.QueryContext(ctx, `SELECT device_id, max(report_ms) FROM device_presence GROUP BY device_id
		HAVING max(seen_ms) > ?`, now.Add(-fsm.PresenceOnline).UnixMilli())
	if err != nil {
		return err
	}
	for q.Next() {
		var r row
		if err := q.Scan(&r.id, &r.report); err != nil {
			q.Close()
			return err
		}
		rows = append(rows, r)
	}
	q.Close()
	if err := q.Err(); err != nil {
		return err
	}
	ms := now.UnixMilli()
	online := map[string]int64{}
	var missing []string
	s.reports.mu.Lock()
	prev := s.reports.online
	s.reports.mu.Unlock()
	for _, r := range rows {
		since, ok := prev[r.id]
		if !ok {
			since = ms
		}
		online[r.id] = since
		acc, err := fsm.DeviceReporting(ctx, s.cfg.State, r.id, ms)
		if err != nil {
			return err
		}
		if acc == nil {
			continue
		}
		three := 3 * acc.Limits.GetIntervalMs()
		if ms-since > three && ms-acc.AcceptedMs > three && ms-r.report > three {
			missing = append(missing, r.id)
		}
	}
	day := reports.DayOf(now)
	s.reports.mu.Lock()
	s.reports.online = online
	var report []string
	if s.reports.missingDay != day {
		if s.reports.missingDay != 0 {
			for id := range s.reports.missing {
				report = append(report, id)
			}
		}
		s.reports.missing, s.reports.missingDay = map[string]bool{}, day
	}
	for _, id := range missing {
		s.reports.missing[id] = true
	}
	s.reports.mu.Unlock()
	if len(report) == 0 {
		return nil
	}
	slices.Sort(report)
	s.audit(ctx, s.cfg.NodeID, auditReportsMissing, "", map[string]any{"count": len(report),
		"devices": report[:min(len(report), maxMissingAlerts)]})
	for _, id := range report[:min(len(report), maxMissingAlerts)] {
		s.RecordAlert(ctx, hookevent.ReportsMissing, id)
	}
	return nil
}

// PruneReports deletes the identified values (plan 65 §3.6, §4.1): after the retention of the class in the version of
// the value; all values of a device without an accepted version (the removal of the device or of its user, the
// withdrawal, "Forget network", the retirement, the end of the grant); and the values of a class that the current
// version does not have at the level identified. A node runs it at the start too, before it answers.
func (s *Server) PruneReports(ctx context.Context) error {
	now := s.cfg.Now()
	// S-513: a removed node keeps no values (its state has its removal, when the command came before it left Raft).
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id = ?`, s.cfg.NodeID).
		Scan(&state); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if state == "removed" {
		for _, q := range []string{`DELETE FROM local_reports`, `DELETE FROM local_report_seq`} {
			if _, err := s.cfg.Local.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := s.cfg.Local.ExecContext(ctx, `DELETE FROM local_reports WHERE received_ms + retention_ms <= ?`,
		now.UnixMilli()); err != nil {
		return err
	}
	devices, err := column(ctx, s.cfg.Local, `SELECT device_id FROM local_reports UNION SELECT device_id FROM local_report_seq`)
	if err != nil {
		return err
	}
	for _, dev := range devices {
		acc, err := fsm.ReportingKept(ctx, s.cfg.State, dev, now.UnixMilli())
		if err != nil {
			return err
		}
		if acc == nil {
			for _, q := range []string{`DELETE FROM local_reports WHERE device_id = ?`,
				`DELETE FROM local_report_seq WHERE device_id = ?`} {
				if _, err := s.cfg.Local.ExecContext(ctx, q, dev); err != nil {
					return err
				}
			}
			continue
		}
		q := `DELETE FROM local_reports WHERE device_id = ? AND (document_id <> ? OR class NOT IN (SELECT value FROM json_each(?)))`
		var keep []string
		for _, c := range acc.Current.GetClasses() {
			if c.GetLevel() == consent.LevelIdentified {
				keep = append(keep, c.GetName())
			}
		}
		list, _ := json.Marshal(append([]string{}, keep...))
		if _, err := s.cfg.Local.ExecContext(ctx, q, dev, acc.DocumentID, string(list)); err != nil {
			return err
		}
	}
	return nil
}

package fsm

// The closed windows of the anonymous reports (release 0.53, plan 65 §3.2, §3.6): the leader keeps the open window in
// memory and submits only the cells that it can show, as the node command REPORT_WINDOW. The state machine checks the
// rules again (the classes and the level of the version, the minimum group size of each cell), keeps each window once,
// and deletes the windows after the retention of their classes.

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// reportDay is the size of a window (plan 65 §3.2, A2-02): one day in UTC.
const reportDay = 24 * time.Hour

// maxWindowCells is the most cells of one class of a window.
const maxWindowCells = 1000

var windowTargetRE = regexp.MustCompile(`^[a-z0-9-]+(:[0-9A-Za-z._+/-]{1,64})?$`)

func applyReportWindow(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	w := &raftv1.ReportWindow{}
	if err := proto.Unmarshal(a.env.GetPayload(), w); err != nil {
		return reject("malformed ReportWindow")
	}
	day := reportDay.Milliseconds()
	switch {
	case w.GetDayMs() <= 0 || w.GetDayMs()%day != 0:
		return reject("ReportWindow: the day %d", w.GetDayMs())
	case a.env.GetSubmittedMs() > 0 && w.GetDayMs() > a.env.GetSubmittedMs()+timeToleranceMs:
		return reject("ReportWindow: the day %d is after the submission", w.GetDayMs())
	case len(w.GetClasses()) == 0:
		return reject("ReportWindow: no class")
	}
	var raw []byte
	err = a.tx.QueryRowContext(ctx, `SELECT v.limits FROM document_versions v JOIN documents d ON d.id = v.document_id
		WHERE d.id = ? AND d.network_id = ? AND d.type = ? AND v.hash = ?`, w.GetDocumentId(), net.id,
		consent.TypeReporting, w.GetVersionHash()).Scan(&raw)
	if err != nil {
		return reject("ReportWindow: no version %x of reporting grant %s", w.GetVersionHash(), w.GetDocumentId())
	}
	limits, err := unmarshalReporting(raw)
	if err != nil || limits == nil {
		return fmt.Errorf("the limits of reporting grant %s: %v", w.GetDocumentId(), err)
	}
	if ok, err := existsTx(ctx, a, `SELECT 1 FROM report_windows WHERE network_id = ? AND day_ms = ? AND version_hash = ?`,
		net.id, w.GetDayMs(), w.GetVersionHash()); err != nil {
		return err
	} else if ok {
		return reject("ReportWindow: the window of day %d is closed already", w.GetDayMs())
	}
	seen := map[string]bool{}
	for _, c := range w.GetClasses() {
		cl := consent.ReportingClassOf(limits, c.GetName())
		switch {
		case cl == nil || cl.GetLevel() != consent.LevelAnonymous || c.GetName() == consent.ClassPeers:
			return reject("ReportWindow: the class %q is not anonymous in the version", c.GetName())
		case seen[c.GetName()]:
			return reject("ReportWindow: the class %s twice", c.GetName())
		case len(c.GetCells()) > maxWindowCells:
			return reject("ReportWindow: %d cells of %s", len(c.GetCells()), c.GetName())
		}
		seen[c.GetName()] = true
		for i, cell := range c.GetCells() {
			switch {
			case cell.GetUsers() < limits.GetMinGroup(): // R-02: the state checks the rule of the leader again
				return reject("ReportWindow: the cell %q of %s has %d users (at least %d)", cell.GetTarget(), c.GetName(),
					cell.GetUsers(), limits.GetMinGroup())
			case !windowTargetRE.MatchString(cell.GetTarget()) ||
				(i > 0 && strings.Compare(c.GetCells()[i-1].GetTarget(), cell.GetTarget()) >= 0):
				return reject("ReportWindow: the target %q of %s", cell.GetTarget(), c.GetName())
			case cell.GetTimes() == nil || len(cell.GetTimes().GetDirect()) != len(cell.GetTimes().GetRelay()) ||
				len(cell.GetTimes().GetDirect()) > 32:
				return reject("ReportWindow: the histogram of %q", cell.GetTarget())
			}
		}
		payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO report_windows VALUES (?, ?, ?, ?, ?, ?, ?)`, net.id, w.GetDayMs(),
			w.GetDocumentId(), w.GetVersionHash(), c.GetName(), payload, cl.GetRetentionMs()); err != nil {
			return err
		}
	}
	// The deletion after the retention (plan 65 §3.6): with the day of the new window, the time of the leader.
	return deleteReportWindows(ctx, a, net.id, w.GetDayMs())
}

// deleteReportWindows deletes the windows after the retention of their class at nowMs: at a new window and at each
// consent step (S-496: also when no new window comes, for example after the end of the grant).
func deleteReportWindows(ctx context.Context, a *apply, networkID string, nowMs int64) error {
	_, err := a.tx.ExecContext(ctx, `DELETE FROM report_windows WHERE network_id = ? AND day_ms + ? + retention_ms <= ?`,
		networkID, reportDay.Milliseconds(), nowMs)
	return err
}

// ReportWindowClass is a class of a closed window (plan 65 §3.6, the readers of step e).
type ReportWindowClass struct {
	DayMs       int64
	DocumentID  string
	VersionHash []byte
	Class       *raftv1.ReportWindowClass
}

// ReportWindows returns the closed windows of the network from the day on (0: all), the newest first, without the
// windows after the retention of their class at nowMs (S-496; 0: all; the state deletes them at the next step).
func ReportWindows(ctx context.Context, q querier, networkID string, fromMs, nowMs int64) ([]ReportWindowClass, error) {
	rows, err := q.QueryContext(ctx, `SELECT day_ms, document_id, version_hash, payload FROM report_windows
		WHERE network_id = ? AND day_ms >= ? AND (? = 0 OR day_ms + ? + retention_ms > ?) ORDER BY day_ms DESC, class`,
		networkID, fromMs, nowMs, reportDay.Milliseconds(), nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportWindowClass
	for rows.Next() {
		var w ReportWindowClass
		var payload []byte
		if err := rows.Scan(&w.DayMs, &w.DocumentID, &w.VersionHash, &payload); err != nil {
			return nil, err
		}
		w.Class = &raftv1.ReportWindowClass{}
		if err := proto.Unmarshal(payload, w.Class); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	slices.SortStableFunc(out, func(a, b ReportWindowClass) int {
		return slices.Index(consent.ReportingClasses, a.Class.GetName()) -
			slices.Index(consent.ReportingClasses, b.Class.GetName())
	})
	return out, rows.Err()
}

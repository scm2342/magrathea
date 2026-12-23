package reports

import (
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// Day is the size of a window (plan 65 §3.2, A2-02): one day in UTC, fixed by the binary.
const Day = 24 * time.Hour

// DayOf returns the start of the day (UTC) of t.
func DayOf(t time.Time) int64 { return t.UTC().Truncate(Day).UnixMilli() }

// Window is the open window of the anonymous reports on the leader (plan 65 §3.6): only in memory, with the set of the
// users of each cell, so that each user counts once (also with two devices on two nodes, A2-01).
type Window struct {
	DayMs       int64
	DocumentID  string
	VersionHash []byte
	cells       map[cellKey]*cell
}

type cellKey struct{ class, target string }

type cell struct {
	users map[string]bool
	times *signv1.ReportHistogram
}

// NewWindow returns an empty window.
func NewWindow(dayMs int64, documentID string, versionHash []byte) *Window {
	return &Window{DayMs: dayMs, DocumentID: documentID, VersionHash: versionHash, cells: map[cellKey]*cell{}}
}

func (w *Window) add(class, target, user string, h *signv1.ReportHistogram) {
	k := cellKey{class, target}
	c := w.cells[k]
	if c == nil {
		c = &cell{users: map[string]bool{}, times: NewHistogram()}
		w.cells[k] = c
	}
	c.users[user] = true
	if h != nil {
		Merge(c.times, h)
	}
}

// Add adds an anonymous report of a device of the user (the node checked it with Check).
func (w *Window) Add(user string, r *signv1.DeviceReport) {
	if r.GetLevel() != consent.LevelAnonymous {
		return
	}
	if h := r.GetHealth(); h != nil {
		// S-488 (SR-2026-12-23): the histogram goes only into the cell of the version. The platform, the access and
		// the certificate have only the count of users: else the difference of two shown cells of the same users is the
		// histogram of a hidden cell (no complement, plan 65 §3.2).
		if h.GetVersion() != "" {
			w.add(consent.ClassHealth, "version:"+h.GetVersion(), user, h.GetTimes())
		}
		if h.GetPlatform() != "" {
			w.add(consent.ClassHealth, "platform:"+h.GetPlatform(), user, nil)
		}
		w.add(consent.ClassHealth, "access:"+h.GetAccess(), user, nil)
		w.add(consent.ClassHealth, "certificate:"+h.GetCertificate(), user, nil)
	}
	for _, c := range r.GetServices() {
		w.add(consent.ClassServices, c.GetTarget(), user, c.GetTimes())
	}
	if h := r.GetPeerKinds(); h != nil {
		w.add(consent.ClassPeerKinds, TargetUserDevice, user, h)
	}
}

// Empty reports whether no report is in the window.
func (w *Window) Empty() bool { return len(w.cells) == 0 }

// Close returns the cells that the minimum group size permits (R-02, R-14): a cell with fewer users goes into the
// cell other of its class; other is shown only with at least minGroup users too. Hidden counts the small cells that
// are not shown. No device and no user is in the result.
func (w *Window) Close(minGroup int) *raftv1.ReportWindow {
	out := &raftv1.ReportWindow{DayMs: w.DayMs, DocumentId: w.DocumentID, VersionHash: w.VersionHash}
	for _, class := range consent.ReportingClasses {
		wc := &raftv1.ReportWindowClass{Name: class}
		other := &cell{users: map[string]bool{}, times: NewHistogram()}
		small := 0
		for k, c := range w.cells {
			if k.class != class {
				continue
			}
			if len(c.users) >= minGroup {
				wc.Cells = append(wc.Cells, &raftv1.ReportWindowCell{Target: k.target, Users: uint32(len(c.users)), // #nosec G115 -- small
					Times: c.times})
				continue
			}
			small++
			for u := range c.users {
				other.users[u] = true
			}
			Merge(other.times, c.times)
		}
		if small > 0 && len(other.users) >= minGroup {
			wc.Cells = append(wc.Cells, &raftv1.ReportWindowCell{Target: TargetOther, Users: uint32(len(other.users)), // #nosec G115 -- small
				Times: other.times})
		} else {
			wc.Hidden = uint32(small) // #nosec G115 -- small
		}
		if len(wc.GetCells()) == 0 && wc.GetHidden() == 0 {
			continue
		}
		slices.SortFunc(wc.Cells, func(a, b *raftv1.ReportWindowCell) int { return strings.Compare(a.GetTarget(), b.GetTarget()) })
		out.Classes = append(out.Classes, wc)
	}
	return out
}

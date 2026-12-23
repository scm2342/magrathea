package server

import (
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/reports"
)

// openWindow is an open window of the statistics with the minimum group size of its version.
type openWindow struct {
	w        *reports.Window
	minGroup uint32
}

// openWindows are the open windows of the leader: one for each version of the reporting grant (S-486,
// SR-2026-12-23). A window closes only at the end of its UTC day, so that devices under two versions on one day do not
// close the windows of each other.
type openWindows map[string]*openWindow

// add adds an anonymous report of the user; it returns the windows of the version that a report of a newer day closes.
func (ws *openWindows) add(day int64, docID string, minGroup uint32, user string, r *signv1.DeviceReport) []*openWindow {
	if *ws == nil {
		*ws = openWindows{}
	}
	key := string(r.GetVersionHash())
	var closed []*openWindow
	o := (*ws)[key]
	if o != nil && o.w.DayMs != day {
		closed, o = append(closed, o), nil
	}
	if o == nil {
		o = &openWindow{w: reports.NewWindow(day, docID, r.GetVersionHash()), minGroup: minGroup}
		(*ws)[key] = o
	}
	o.w.Add(user, r)
	return closed
}

// closeBefore removes and returns the windows of a day before the day of dayMs (all windows when dayMs is 0).
func (ws *openWindows) closeBefore(dayMs int64) []*openWindow {
	var closed []*openWindow
	for k, o := range *ws {
		if dayMs == 0 || o.w.DayMs < dayMs {
			closed = append(closed, o)
			delete(*ws, k)
		}
	}
	return closed
}

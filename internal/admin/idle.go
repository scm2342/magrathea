package admin

import (
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// IdleNotices are the lines about the idle limit and the confirmation limit for the status of this device (release
// 0.28, plan 35): the refusal of the server nodes, or the warning before the confirmation is due.
func IdleNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	how := "log in on this device (magrathea login, the TUI, the web GUI or the app)"
	if !st.GetUserDevice() {
		how = "an admin must confirm it (magrathea admin device confirm-idle)"
	}
	if r := st.GetRenewalRefused(); r != "" {
		return []string{"The server nodes refuse new certificates: " + r + ". To continue, " + how + "."}
	}
	due := st.GetConfirmDueMs()
	if due > 0 && now.Add(statemodel.IdleWarning).UnixMilli() >= due {
		return []string{"The confirmation of this device is due on " + time.UnixMilli(due).Local().Format("2006-01-02 15:04") +
			": before it, " + how + ", else the device loses its connection."}
	}
	return nil
}

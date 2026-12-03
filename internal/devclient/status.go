package devclient

import "strings"
import "github.com/scm2342/magrathea/internal/statemodel"

import "time"

import "github.com/scm2342/magrathea/gen/magrathea/local/v1"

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

// PathText is the path of a tunnel for the frontends (release 0.25, plan 34): "direct", "via n1" (the relays), or
// "no path yet"; an agent before release 0.25 gives no path: "".
func PathText(t *localv1.LocalTunnel) string {
	switch t.GetPath() {
	case "direct":
		return "direct"
	case "relay":
		return "via " + strings.Join(t.GetRelays(), ", ")
	case "none":
		return "no path yet"
	}
	return ""
}

// PathCounts counts the tunnels by path: direct, through a relay, and without a path yet.
func PathCounts(ts []*localv1.LocalTunnel) (direct, relay, none int) {
	for _, t := range ts {
		switch t.GetPath() {
		case "direct":
			direct++
		case "relay":
			relay++
		case "none":
			none++
		}
	}
	return
}

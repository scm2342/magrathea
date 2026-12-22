package devclient

import (
	"fmt"
	"strings"
)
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

// DocumentNotices are the lines about the documents that wait for this device or its user (release 0.35, plan 47
// §4.3): the restriction, the deadline of a required document, or an optional one to read.
// DebugNotices is the session of an admin under the debug grant of this device (release 0.40, plan 47 §6.1), without
// the name of the admin (the lock screen; magrathea debug status has it).
func DebugNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	until := st.GetDebugAdminUntilMs()
	if until <= now.UnixMilli() {
		return nil
	}
	return []string{"an admin started a debug session on this device until " + time.UnixMilli(until).Local().Format("15:04") +
		" (magrathea debug off ends it)"}
}

func DocumentNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	n := st.GetDocumentsWaiting()
	if n == 0 {
		return nil
	}
	docs := "1 document"
	if n > 1 {
		docs = fmt.Sprintf("%d documents", n)
	}
	switch dl := st.GetDocumentsDeadlineMs(); {
	case st.GetDocumentsRestricted():
		return []string{"this device is restricted (it reaches only the server nodes) until you accept: " + docs +
			" (magrathea consent list)"}
	case dl > 0 && time.UnixMilli(dl).After(now):
		return []string{docs + " to accept before " + time.UnixMilli(dl).Local().Format("2006-01-02 15:04") +
			"; after it, this device is restricted (magrathea consent list)"}
	case dl > 0:
		return []string{docs + " to accept now: the deadline passed (magrathea consent list)"}
	}
	return []string{docs + " to read (magrathea consent list)"}
}

// ServiceNotices is the line of plan 61 §8 while a service of this device is in the overlay: "this device offers N
// services".
func ServiceNotices(st *localv1.GetStatusResponse) []string {
	n := st.GetServicesOffered()
	if n == 0 {
		return nil
	}
	svc := "1 service"
	if n > 1 {
		svc = fmt.Sprintf("%d services", n)
	}
	return []string{"this device offers " + svc + " in the network (magrathea services list)"}
}

// overlapPaths are the texts of the paths of an overlap (internal/hostnet).
var overlapPaths = map[string]string{
	"underlay": "a part stays on the local network",
	"tunnel":   "a part of the local network goes into the tunnel",
	"unclear":  "the system decides",
}

// OverlapLine is the text of a route of Magrathea that overlaps a local network of the device (questions 534, 535);
// network is the local network (empty: not known, the view of an admin). Empty: an unknown path.
func OverlapLine(route, path, network string) string {
	p, ok := overlapPaths[path]
	if !ok {
		return ""
	}
	local := "a local network"
	if network != "" {
		local = "the local network " + network
	}
	return "the route " + route + " overlaps " + local + ": " + p
}

// OverlapNotices are the lines about the routes of Magrathea that overlap a local network of this device (questions
// 534, 535), for the status of this device.
func OverlapNotices(st *localv1.GetStatusResponse) []string {
	var out []string
	for _, o := range st.GetRouteOverlaps() {
		if l := OverlapLine(o.GetRoute(), o.GetPath(), o.GetNetwork()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

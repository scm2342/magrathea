package devclient

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// GrantEndNotice is the time before the end of the debug grant of the device from which the frontends show it (plan
// 65 §6, as the notice before the end of an acceptance, plan 47 §4.5).
const GrantEndNotice = 14 * 24 * time.Hour

// The ways to end a session of an admin, as the suffix of a notice. EndByWithdrawal: under a grant without the end by
// the user (plan 65 §5).
const (
	EndByDebugOff   = " (magrathea debug off ends it)"
	EndByWithdrawal = " (only the withdrawal of the debug grant ends it: magrathea debug grant withdraw)"
)

// DebugNotices is the session of an admin under the debug grant of this device (release 0.40, plan 47 §6.1), without
// the name of the admin (the lock screen; magrathea debug status has it), a running local diagnostic capture (plan
// 75), and (plan 65 §5, §6) the end of the grant in the next 14 days.
func DebugNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	var out []string
	if until := st.GetDebugAdminUntilMs(); until > now.UnixMilli() {
		line := "an admin started a debug session on this device without an end"
		if until != math.MaxInt64 {
			end := time.UnixMilli(until).Local()
			if end.Sub(now) > 24*time.Hour {
				line = "an admin started a debug session on this device until " + end.Format("2006-01-02 15:04")
			} else {
				line = "an admin started a debug session on this device until " + end.Format("15:04")
			}
		}
		if st.GetDebugAdminNoUserEnd() {
			out = append(out, line+EndByWithdrawal)
		} else {
			out = append(out, line+EndByDebugOff)
		}
	}
	if until := st.GetCaptureUntilMs(); until > now.UnixMilli() { // plan 75 §5
		out = append(out, "a local diagnostic capture runs on this device until "+
			time.UnixMilli(until).Local().Format("2006-01-02 15:04")+" (magrathea debug capture stop ends it)")
	}
	if end := st.GetDebugGrantEndMs(); end > now.UnixMilli() && time.UnixMilli(end).Sub(now) <= GrantEndNotice {
		out = append(out, "the debug grant of this device ends on "+time.UnixMilli(end).Local().Format("2006-01-02 15:04")+
			" (magrathea debug grant)")
	}
	return out
}

// DebugEnd is the end of a debug session in words: "no end" for a session without an end (plan 65 §5), else the
// local time.
func DebugEnd(untilMs int64) string {
	if untilMs == math.MaxInt64 {
		return "no end"
	}
	return time.UnixMilli(untilMs).Local().Format("2006-01-02 15:04")
}

// DebugDay is the number of whole days since the start of a session of an admin (the local clock): the tray and the
// app give a new notification each day of a long session (plan 65 §5, question 562).
func DebugDay(startMs int64, now time.Time) int64 {
	if startMs <= 0 || now.UnixMilli() < startMs {
		return 0
	}
	return (now.UnixMilli() - startMs) / (24 * time.Hour).Milliseconds()
}

// GrantLimitWords are the limits of a debug grant for a session of an admin in words: the longest session (or none),
// and the end by the user with its pause (or only the withdrawal).
func GrantLimitWords(l *signv1.DebugGrant) string {
	var parts []string
	if l.GetNoSessionEnd() {
		parts = append(parts, "sessions of an admin without an end")
	} else {
		parts = append(parts, "sessions of an admin of at most "+consent.Words(time.Duration(l.GetMaxSessionMs())*time.Millisecond))
	}
	if l.GetNoUserEnd() {
		parts = append(parts, "only the withdrawal of the grant ends a session of an admin")
	} else {
		parts = append(parts, "a pause of "+consent.Words(time.Duration(l.GetPauseMs())*time.Millisecond)+" after your end")
	}
	return strings.Join(parts, ", ")
}

// ReportReadsHint is the suffix of the notice of the reads: the command that names the readers.
const ReportReadsHint = " (magrathea reports reads)"

// ReportReadNotices are the reads of the identified values of this device in the last 24 hours (plan 65 §4), one
// line, without the names of the readers (the lock screen; magrathea reports reads has them).
func ReportReadNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	var classes []string
	n := 0
	for _, r := range st.GetReportReads() {
		if r.GetTimeMs() < now.Add(-24*time.Hour).UnixMilli() {
			continue
		}
		n++
		for _, c := range r.GetClasses() {
			if !slices.Contains(classes, c) {
				classes = append(classes, c)
			}
		}
	}
	if n == 0 {
		return nil
	}
	who := "a person read"
	if n > 1 {
		who = strconv.Itoa(n) + " persons read"
	}
	// S-499 (SR-2026-12-23): no time in the line; the tray and the app notify when the line changes, so a later read
	// of the same reader gives no new notification (magrathea reports reads has the times).
	return []string{who + " the identified values of this device in the last 24 hours: " + strings.Join(classes, ", ") +
		ReportReadsHint}
}

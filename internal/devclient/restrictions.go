package devclient

import (
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The causes of ConfigBundle.restrictions (plan 79 §4.10; statemodel.CauseConsent and the others: this package does
// not import the state model).
const (
	restrictionConsent = "consent"
	restrictionMissing = "missing"
	restrictionNotice  = "notice"
)

// RestrictionNotices are the lines about the causes of the restriction of this device and the notices of the mode
// required (plan 79 §4.10, G-15), for magrathea status, the web GUI of the user and the Android app: for each
// gatekeeper "restricted by <gatekeeper> since <time>", then "Message of <gatekeeper>, not verified: <text>", then
// "Help: <help>"; a notice with its deadline. The consent cause has a line only when the documents do not say it
// (DocumentNotices). The times are in the location of now. An agent before release 0.60, or a network before the
// gate, gives no list: then only DocumentNotices says that the device is restricted.
func RestrictionNotices(st *localv1.GetStatusResponse, now time.Time) []string {
	var out []string
	for _, r := range st.GetRestrictions() {
		gk := textsafe.Clean(r.GetGatekeeper())
		switch r.GetCause() {
		case restrictionConsent:
			if !st.GetDocumentsRestricted() {
				out = append(out, "restricted"+since(r, now)+": a document waits for your acceptance (magrathea consent list)")
			}
			continue
		case restrictionNotice:
			when := restrictionTime(r.GetDeadlineMs(), now)
			line := gk + " has no current report of this device: after " + when + ", this device is restricted"
			if r.GetDeadlineMs() <= now.UnixMilli() {
				line = gk + " has no current report of this device: the deadline " + when +
					" passed, and this device becomes restricted at the next check"
			}
			out = append(out, line)
		case restrictionMissing:
			line := "restricted by " + gk + since(r, now) + ": " + gk + " has no current report of this device"
			if r.GetSinceMs() == 0 {
				line = "restricted by " + gk + ": " + gk + " has no report of this device yet"
			}
			out = append(out, line+exemptText(r))
		default: // gatekeeper: a verdict restrict
			line := "restricted by " + gk + since(r, now)
			if end := r.GetEndMs(); end > 0 {
				line += " until " + restrictionTime(end, now)
			}
			if reason := r.GetReason(); reason != "" {
				line += " (reason: " + textsafe.Clean(reason) + ")"
			}
			out = append(out, line+exemptText(r))
		}
		if t := r.GetText(); t != "" {
			out = append(out, "Message of "+gk+", not verified: "+oneLine(t))
		}
		if h := r.GetHelp(); h != "" {
			out = append(out, "Help: "+oneLine(h))
		}
	}
	return out
}

// RestrictedBy are the names of the gatekeepers whose causes restrict this device now (not a notice, not exempt), for
// a notification without the texts (the lock screen).
func RestrictedBy(list []*apiv1.Restriction) []string {
	var out []string
	for _, r := range list {
		if r.GetCause() == restrictionConsent || r.GetCause() == restrictionNotice || r.GetExempt() {
			continue
		}
		out = append(out, textsafe.Clean(r.GetGatekeeper()))
	}
	return out
}

func since(r *apiv1.Restriction, now time.Time) string {
	if r.GetSinceMs() == 0 {
		return ""
	}
	return " since " + restrictionTime(r.GetSinceMs(), now)
}

func exemptText(r *apiv1.Restriction) string {
	if !r.GetExempt() {
		return ""
	}
	return "; an admin exempted this device, so this cause has no effect until the exemption ends"
}

func restrictionTime(ms int64, now time.Time) string {
	return time.UnixMilli(ms).In(now.Location()).Format("2006-01-02 15:04")
}

// oneLine is a text of a gatekeeper on one line, without control characters (the state machine accepts only plain
// text; a client does not depend on it).
func oneLine(s string) string {
	return textsafe.Clean(strings.Join(strings.Fields(s), " "))
}

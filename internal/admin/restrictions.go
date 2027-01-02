package admin

import (
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// RestrictionText is the short text of the causes of the restriction of a device and of the notices of the mode
// required (plan 79 §4.10), for the device lists of the admins (the CLI, the web GUI, the TUI): for example
// "restricted: consent; gatekeeper wonko (disk-unencrypted); no current report for zaphod (exempt)". The texts of the
// gatekeepers are in the details of the device, not here. "" without a cause and a notice.
func RestrictionText(d *apiv1.Device) string {
	var causes, notices []string
	for _, r := range d.GetRestrictions() {
		gk := textsafe.Clean(r.GetGatekeeper())
		var t string
		switch r.GetCause() {
		case "consent":
			t = "consent"
		case "notice":
			notices = append(notices, gk+" needs a new report before "+
				time.UnixMilli(r.GetDeadlineMs()).Local().Format("2006-01-02 15:04"))
			continue
		case "missing":
			t = "no current report for " + gk
		default:
			t = "gatekeeper " + gk
			if r.GetReason() != "" {
				t += " (" + textsafe.Clean(r.GetReason()) + ")"
			}
		}
		if r.GetExempt() {
			t += " (exempt)"
		}
		causes = append(causes, t)
	}
	var parts []string
	if len(causes) > 0 {
		parts = append(parts, "restricted: "+strings.Join(causes, "; "))
	}
	parts = append(parts, notices...)
	if d.GetRestrictionNotShown() {
		parts = append(parts, "the agent can not show the reason to its user")
	}
	return strings.Join(parts, "; ")
}

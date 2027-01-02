package admin

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestRestrictionText (plan 79 §4.10): the causes and the notices of a device for the device lists of the admins,
// without the texts of the gatekeepers, and the note of an agent that can not show the reason.
func TestRestrictionText(t *testing.T) {
	deadline := time.Date(2027, 1, 9, 12, 0, 0, 0, time.Local).UnixMilli()
	d := &apiv1.Device{Restrictions: []*apiv1.Restriction{{Cause: "consent", SinceMs: 1},
		{Cause: "gatekeeper", Gatekeeper: "wonko", Reason: "disk-unencrypted", Text: "a text"},
		{Cause: "missing", Gatekeeper: "yy", Exempt: true},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: deadline}}, RestrictionNotShown: true}
	want := "restricted: consent; gatekeeper wonko (disk-unencrypted); no current report for yy (exempt); zaphod needs " +
		"a new report before 2027-01-09 12:00; the agent can not show the reason to its user"
	if got := RestrictionText(d); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := RestrictionText(&apiv1.Device{}); got != "" {
		t.Errorf("no cause: %q", got)
	}
}

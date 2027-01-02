package devclient

import (
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestRestrictionNotices (plan 79 §4.10, G-15): the lines of each cause with the label of the text of the gatekeeper,
// the help, a notice with its deadline, the exemption; the consent cause only when the documents do not say it; no
// control characters from a text.
func TestRestrictionNotices(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	at := func(h int) int64 { return now.Add(time.Duration(h) * time.Hour).UnixMilli() }
	st := &localv1.GetStatusResponse{Restrictions: []*apiv1.Restriction{
		{Cause: "consent", SinceMs: at(-48)},
		{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: at(-2), EndMs: at(24), Reason: "disk-unencrypted",
			Text: "Turn on the disk\x1b[31m encryption.\nThen wait.", Help: "https://help.example/disk"},
		{Cause: "missing", Gatekeeper: "intune"},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: at(30), Help: "call 1234"},
		{Cause: "missing", Gatekeeper: "zz", SinceMs: at(-1), Exempt: true},
	}}
	want := []string{
		"restricted since 2026-12-31 12:00: a document waits for your acceptance (magrathea consent list)",
		"restricted by wonko since 2027-01-02 10:00 until 2027-01-03 12:00 (reason: disk-unencrypted)",
		`Message of wonko, not verified: Turn on the disk\x1b[31m encryption. Then wait.`,
		"Help: https://help.example/disk",
		"restricted by intune: intune has no report of this device yet",
		"zaphod has no current report of this device: after 2027-01-03 18:00, this device is restricted",
		"Help: call 1234",
		"restricted by zz since 2027-01-02 11:00: zz has no current report of this device; an admin exempted this " +
			"device, so this cause has no effect until the exemption ends",
	}
	if got := RestrictionNotices(st, now); !slices.Equal(got, want) {
		t.Errorf("the lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The documents say the consent cause.
	st.DocumentsWaiting, st.DocumentsRestricted = 1, true
	if got := RestrictionNotices(st, now); slices.ContainsFunc(got, func(l string) bool {
		return strings.Contains(l, "consent list")
	}) {
		t.Errorf("the consent cause two times: %q", got)
	}
	if got := RestrictedBy(st.GetRestrictions()); !slices.Equal(got, []string{"wonko", "intune"}) {
		t.Errorf("RestrictedBy: %q", got)
	}
	// A passed deadline of a notice.
	st.Restrictions = []*apiv1.Restriction{{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: at(-1)}}
	if got := RestrictionNotices(st, now); len(got) != 1 || !strings.Contains(got[0], "passed") {
		t.Errorf("a passed deadline: %q", got)
	}
	// An agent before release 0.60: no list, no line.
	if got := RestrictionNotices(&localv1.GetStatusResponse{DocumentsRestricted: true}, now); got != nil {
		t.Errorf("without a list: %q", got)
	}
}

package mobile

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestNoticesForTheApp: the cards of the tab Home show no commands of the CLI, and each line starts with an upper-case
// letter (the idle limit, the documents, the debug session).
func TestNoticesForTheApp(t *testing.T) {
	soon := strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10)
	for _, tc := range []struct {
		name, got, want string
	}{
		{"idle refused", IdleNotices(`{"renewalRefused":"idle","userDevice":true}`),
			"The server nodes refuse new certificates: idle. Log in on this device to connect again."},
		{"idle due", IdleNotices(`{"confirmDueMs":"` + soon + `","userDevice":true}`), "Log in on this device before this date."},
		{"idle admin", IdleNotices(`{"renewalRefused":"idle"}`), "An admin must confirm this device."},
		{"documents", DocumentNotices(`{"documentsWaiting":2}`), "2 documents to read."},
		{"restricted", DocumentNotices(`{"documentsWaiting":1,"documentsRestricted":true}`), "This device is restricted"},
		{"deadline", DocumentNotices(`{"documentsWaiting":1,"documentsDeadlineMs":"1"}`), "1 document to accept now: the deadline passed."},
		{"debug", DebugNotices(`{"debugAdminUntilMs":"` + soon + `"}`), "An admin started a debug session"},
		{"overlap", OverlapNotices(`{"routeOverlaps":[{"route":"192.168.0.0/16","path":"underlay","network":"192.168.1.0/24"}]}`),
			"The route 192.168.0.0/16 overlaps the local network 192.168.1.0/24: a part stays on the local network."},
	} {
		if !strings.Contains(tc.got, tc.want) || strings.Contains(tc.got, "magrathea") {
			t.Errorf("%s: %q, want %q and no command", tc.name, tc.got, tc.want)
		}
		if tc.got == "" || tc.got[:1] != strings.ToUpper(tc.got[:1]) {
			t.Errorf("%s: %q does not start with an upper-case letter", tc.name, tc.got)
		}
	}
}

// TestErrorsForTheApp: the app shows these errors as they are; they tell the next step, without the name of the
// package.
func TestErrorsForTheApp(t *testing.T) {
	c := &Core{}
	_, closeErr := c.CloseTunnel("n1")
	_, exitErr := c.SetExit("off")
	_, grantsErr := c.Grants()
	_, confirmErr := c.Confirm("", "")
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"close", closeErr, "Connect first: the VPN is off."},
		{"exit", exitErr, "Connect first: the VPN is off."},
		{"grants", grantsErr, "Connect first"},
		{"grant", c.SetGrant("doc_1", "abcd", true), "Connect first"},
		{"debug", c.SetDebug(true, 3600000, "", false), "Connect first"},
		{"confirm", confirmErr, "Open the review again."},
	} {
		if tc.err == nil || !strings.HasPrefix(tc.err.Error(), tc.want) && !strings.HasSuffix(tc.err.Error(), tc.want) ||
			strings.Contains(tc.err.Error(), "mobile:") {
			t.Errorf("%s: %v, want %q", tc.name, tc.err, tc.want)
		}
	}
}

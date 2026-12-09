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
			"The server nodes refuse new certificates: idle. To continue, log in on this device."},
		{"idle due", IdleNotices(`{"confirmDueMs":"` + soon + `","userDevice":true}`), "log in on this device, else"},
		{"idle admin", IdleNotices(`{"renewalRefused":"idle"}`), "To continue, an admin must confirm it."},
		{"documents", DocumentNotices(`{"documentsWaiting":2}`), "2 documents to read."},
		{"restricted", DocumentNotices(`{"documentsWaiting":1,"documentsRestricted":true}`), "This device is restricted"},
		{"deadline", DocumentNotices(`{"documentsWaiting":1,"documentsDeadlineMs":"1"}`), "1 document to accept now: the deadline passed."},
		{"debug", DebugNotices(`{"debugAdminUntilMs":"` + soon + `"}`), "An admin started a debug session"},
	} {
		if !strings.Contains(tc.got, tc.want) || strings.Contains(tc.got, "magrathea") {
			t.Errorf("%s: %q, want %q and no command", tc.name, tc.got, tc.want)
		}
		if tc.got == "" || tc.got[:1] != strings.ToUpper(tc.got[:1]) {
			t.Errorf("%s: %q does not start with an upper-case letter", tc.name, tc.got)
		}
	}
}

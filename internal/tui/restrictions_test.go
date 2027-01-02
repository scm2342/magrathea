package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestRestrictionNotices (plan 79 §4.10, G-15): This device shows the causes of a restriction, the text of the
// gatekeeper with the label "not verified" and the help.
func TestRestrictionNotices(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	f.access = func(st *localv1.GetStatusResponse) {
		st.Restrictions = []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: 1,
			Text: "Turn on the disk encryption.", Help: "Ask the service desk"}}
	}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})
	wantText(t, m, "restricted by wonko since", "Message of wonko, not verified: Turn on the disk encryption.",
		"Help: Ask the service desk")
}

// TestRestrictionDetails (plan 79 §4.10): the preview of a device of the admins has the causes and the texts of the
// gatekeepers with the label "not verified"; the details view has all fields.
func TestRestrictionDetails(t *testing.T) {
	f := adminFake(t)
	f.devices = []*apiv1.Device{{Id: "dev_1", Name: "laptop", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE,
		Restrictions: []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", Reason: "disk-unencrypted",
			Text: "Turn on the disk encryption."}}, RestrictionNotShown: true}}
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 160, Height: 50})
	goTab(t, m, tabDevices)
	wantScreen(t, m, "restricted: gatekeeper wonko (disk-unencrypted); the agent can not show the reason",
		"wonko, not verified: Turn on the disk encryption.")
	keys(t, m, "enter")
	// protojson puts one or two spaces after the colon (it changes with the binary on purpose): the test checks the
	// field and the value separately.
	if s := strings.Join(strings.Fields(screen(m)), " "); !strings.Contains(s, `"restrictionNotShown": true`) {
		t.Fatalf("the details have no restrictionNotShown: true:\n%s", screen(m))
	}
}

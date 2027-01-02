package gui

import (
	"html"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestRestrictions (plan 79 §4.10, G-15): the page "This device" shows each cause of a restriction with the gatekeeper,
// the text with the label "not verified" and the help (as magrathea status); the device list of the admins has the
// short text of the causes, and the details have the text of the gatekeeper.
func TestRestrictions(t *testing.T) {
	e := newEnv(t)
	e.login()
	now := e.f.now()
	list := []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: now.UnixMilli(),
		Reason: "disk-unencrypted", Text: "Turn on the <b>disk</b> encryption.", Help: "Ask the service desk"},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: now.Add(72 * time.Hour).UnixMilli()}}
	e.f.status = func(st *localv1.GetStatusResponse) { st.Restrictions = list }
	body := html.UnescapeString(e.req("GET", "/device", nil, nil).Body.String())
	for _, want := range []string{">Restricted</h2>", "restricted by wonko since ", "(reason: disk-unencrypted)",
		"Message of wonko, not verified: Turn on the <b>disk</b> encryption.", "Help: Ask the service desk",
		"zaphod has no current report of this device: after "} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	if strings.Contains(e.req("GET", "/device", nil, nil).Body.String(), "<b>disk</b>") {
		t.Error("the text of a gatekeeper is not escaped")
	}
	e.f.session, e.f.restrictions = true, list
	body = html.UnescapeString(e.req("GET", "/devices", nil, nil).Body.String())
	for _, want := range []string{"restricted: gatekeeper wonko (disk-unencrypted)", "zaphod needs a new report before",
		"Turn on the <b>disk</b> encryption."} {
		if !strings.Contains(body, want) {
			t.Errorf("the device list has no %q", want)
		}
	}
	e.f.status, e.f.restrictions = nil, nil
	if body := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(body, "h-restricted") {
		t.Error("This device shows a restriction without a cause")
	}
}

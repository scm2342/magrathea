package gui

import (
	"strings"
	"testing"
)

// TestDeviceDetailsNames (GUI review 0.54: R2 M8): the details of a device show the names of the IDs, with the ID
// after the name ("laptop (dev_laptop)"); the owner of a service device is its profile by name, not prf_….
func TestDeviceDetailsNames(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.idleService = true, true
	body := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{"<dt>id</dt><dd>laptop (dev_laptop)</dd>", "<dt>owner</dt><dd>profile:servers (prf_servers)</dd>",
		"<td>profile:servers</td>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Devices has no %q", want)
		}
	}
	if strings.Contains(body, "<td>profile:<wbr>prf_") {
		t.Error("the owner column shows the ID of the profile")
	}
	body = e.req("GET", "/users", nil, nil).Body.String()
	if !strings.Contains(body, "<dt>id</dt><dd>alice (usr_alice)</dd>") {
		t.Error("the details of a user show the raw ID")
	}
}

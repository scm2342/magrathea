package gui

import (
	"strings"
	"testing"
)

// TestDeviceStateFilter (release 0.27): the pages Devices and Certificates hide the revoked devices by default; the
// state filter shows them, or only the devices that wait.
func TestDeviceStateFilter(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.revoked = true
	for _, page := range []string{"/devices", "/certificates"} {
		body := e.req("GET", page, nil, nil).Body.String()
		if strings.Contains(body, "old-tablet") || !strings.Contains(body, "laptop") {
			t.Errorf("%s: the revoked device is shown, or the active one is not", page)
		}
		if !strings.Contains(body, "1 revoked devices are not shown.") || !strings.Contains(body, `?state=all"`) ||
			!strings.Contains(body, `<option selected>current</option>`) {
			t.Errorf("%s: no note of the hidden devices, or no state filter", page)
		}
		body = e.req("GET", page+"?state=all", nil, nil).Body.String()
		if !strings.Contains(body, "old-tablet") || strings.Contains(body, "are not shown") {
			t.Errorf("%s?state=all: the revoked device is not shown", page)
		}
		body = e.req("GET", page+"?state=revoked", nil, nil).Body.String()
		if !strings.Contains(body, "old-tablet") || strings.Contains(body, ">laptop<") {
			t.Errorf("%s?state=revoked: %s", page, body)
		}
	}
	body := e.req("GET", "/devices?state=waiting&q=ph", nil, nil).Body.String()
	if !strings.Contains(body, "phone") || strings.Contains(body, ">laptop<") || !strings.Contains(body, `state=all&amp;q=ph"`) {
		t.Errorf("state=waiting: %s", body)
	}
	// An unknown value is the default.
	if body := e.req("GET", "/devices?state=bogus", nil, nil).Body.String(); strings.Contains(body, "old-tablet") {
		t.Error("state=bogus shows the revoked device")
	}
}

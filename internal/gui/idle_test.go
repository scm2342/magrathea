package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestIdleLimitsGUI (release 0.28, plan 35): the network defaults on the page Advanced, the limits of a user, and the
// confirmation of an idle service device on the page Devices (as admin device idle-defaults, user idle and device
// confirm-idle).
func TestIdleLimitsGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idleService = true
	if body := e.req("GET", "/advanced", nil, nil).Body.String(); !strings.Contains(body, "<h2>Idle devices</h2>") ||
		!strings.Contains(body, `action="/advanced/idle"`) {
		t.Error("the page Advanced has no form of the limits")
	}
	e.apply(e.req("POST", "/advanced/idle", url.Values{"idleuser": {"30d"}, "confirmuser": {"180d"}, "idleservice": {"off"},
		"confirmservice": {"off"}}, nil))
	if op := e.f.lastOp().GetSetNetworkIdle(); op.GetIdleUserMs() != 30*86400_000 || op.GetConfirmUserMs() != 180*86400_000 ||
		op.GetIdleServiceMs() != 0 {
		t.Fatalf("the network defaults: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/advanced/idle", url.Values{"idleuser": {"inherit"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("inherit for the network")
	}
	e.apply(e.req("POST", "/limits/usr_bob", url.Values{"idle": {"60d"}, "confirm": {""}, "name": {"bob"}}, nil))
	if op := e.f.lastOp().GetSetIdleLimit(); op.GetSubjectId() != "usr_bob" || op.GetIdleMs() != 60*86400_000 || op.GetConfirmMs() != -1 {
		t.Fatalf("the limits of a user: %v", e.f.lastOp())
	}
	body := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{`>active</span> <span class="state-note">idle: no renewal for longer than 7 days`, `/devices/dev_srv/confirm-idle`,
		`action="/limits/dev_srv"`, "Effective: idle 7 days (profile)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Devices has no %q", want)
		}
	}
	if strings.Contains(body, "/devices/dev_laptop/confirm-idle") {
		t.Error("a confirmation of a user device")
	}
	e.apply(e.req("POST", "/devices/dev_srv/confirm-idle", url.Values{}, nil))
	if op := e.f.lastOp().GetConfirmDevice(); op.GetDeviceId() != "dev_srv" {
		t.Fatalf("confirm-idle: %v", e.f.lastOp())
	}
}

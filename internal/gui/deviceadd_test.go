package gui

import (
	"net/http"
	"strings"
	"testing"
)

// TRAY-11 (plan 67 B17): the tray opens "Add a device" through the route device/add: the page This device at its
// section "Add a device".
func TestDeviceAddRoute(t *testing.T) {
	e := newEnv(t)
	e.login()
	w := e.req("GET", "/device/add", nil, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/device#h-add" {
		t.Fatalf("device/add: %d %q", w.Code, w.Header().Get("Location"))
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b, `id="h-add"`) {
		t.Error("the page This device has no section h-add")
	}
}

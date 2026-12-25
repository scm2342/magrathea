package gui

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// Plan 67 B5 (GUI-01, GUI-22, the target R5): a list page of a large network has at most 100 rows, the count of all
// rows and a link to the next page; the actions of a row come only on request; an update without a change sends no
// page again.
func TestLargeNetworkListPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.many = 2000
	main := map[string]string{"X-Magrathea-Part": "main"}

	w := e.req("GET", "/devices", nil, main)
	b := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("devices: %d %s", w.Code, b)
	}
	if len(b) > 100_000 {
		t.Errorf("the page Devices with 2000 devices has %d bytes (limit 100 000)", len(b))
	}
	if n := strings.Count(b, "<tr id="); n != listLimit {
		t.Errorf("%d rows, want %d", n, listLimit)
	}
	if !strings.Contains(b, "Rows 1 to 100 of 2005.") {
		t.Errorf("no count of all rows")
	}
	if !strings.Contains(b, `href="/devices?page=2" rel="next"`) {
		t.Errorf("no link to the next page")
	}
	if strings.Contains(b, "/devices/dev_m0005/rename") || strings.Contains(b, "/devices/dev_phone/approve") {
		t.Errorf("the actions of the rows are on the page without a request")
	}
	if !strings.Contains(b, `href="/devices?open=dev_m0005#row-dev_m0005"`) {
		t.Errorf("no link to the actions of a row (without the script)")
	}

	// The last page, with the filter in the links.
	b = e.req("GET", "/devices?q=m1&page=10", nil, main).Body.String()
	if !strings.Contains(b, "Rows 901 to 1000 of 1000.") || !strings.Contains(b, `href="/devices?page=9&amp;q=m1" rel="prev"`) ||
		strings.Contains(b, `rel="next"`) {
		t.Errorf("the last page of the filter m1: %s", regexp.MustCompile(`(?s)Rows.{0,400}`).FindString(b))
	}

	// The actions of one row: in the page with open=, and alone for the script.
	b = e.req("GET", "/devices?open=dev_m0005", nil, main).Body.String()
	if !strings.Contains(b, "/devices/dev_m0005/rename") || strings.Contains(b, "/devices/dev_m0006/rename") {
		t.Errorf("open=dev_m0005 does not show only its actions")
	}
	b = e.req("GET", "/devices?q=pho&open=dev_phone", nil, map[string]string{"X-Magrathea-Part": "panel"}).Body.String()
	if !strings.Contains(b, "/devices/dev_phone/approve") || strings.Contains(b, "<table") || strings.Contains(b, "dev_m0005") {
		t.Errorf("the panel of a row: %s", b)
	}

	// No new page without a change.
	w = e.req("GET", "/devices", nil, main)
	tag := w.Header().Get("ETag")
	if tag == "" {
		t.Fatal("no ETag on an update")
	}
	if w = e.req("GET", "/devices", nil, map[string]string{"X-Magrathea-Part": "main", "If-None-Match": tag}); w.Code != http.StatusNotModified ||
		w.Body.Len() != 0 || w.Header().Get("X-Magrathea-Instance") == "" {
		t.Errorf("an update without a change: %d, %d bytes, instance %q", w.Code, w.Body.Len(), w.Header().Get("X-Magrathea-Instance"))
	}
}

// Plan 67 B5 (GUI-05): each page has its own interval of the updates.
func TestRefreshIntervalOfEachPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	for _, c := range []struct{ path, want string }{
		{"/device", `data-refresh="5"`}, {"/dashboard", `data-refresh="15"`}, {"/devices", `data-refresh="15"`},
		{"/users", `data-refresh="15"`}, {"/audit", `data-refresh="60"`}, {"/topology", `data-refresh="60"`},
	} {
		if b := e.req("GET", c.path, nil, nil).Body.String(); !strings.Contains(b, c.want) {
			t.Errorf("%s: no %s (%s)", c.path, c.want, regexp.MustCompile(`data-refresh="\d+"`).FindString(b))
		}
	}
}

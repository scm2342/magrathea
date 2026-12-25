package gui

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// GUI-09 (plan 67 B9): a double click on the button of the review runs the change one time. The second POST waits
// for the first and gets its result; a later POST, also "Cancel", and the page of the review give the same result.
func TestReviewRunsOnce(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	loc := e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"notebook"}}, nil).Header().Get("Location")
	e.f.submitGate, e.f.submitStarted = make(chan struct{}), make(chan struct{}, 2)
	first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- e.req("POST", loc, url.Values{"action": {"apply"}}, nil) }()
	<-e.f.submitStarted
	go func() { second <- e.req("POST", loc, url.Values{"action": {"apply"}}, nil) }()
	time.Sleep(50 * time.Millisecond) // the second POST is in the GUI and waits
	close(e.f.submitGate)
	w1, w2 := <-first, <-second
	if n := e.f.count("submit"); n != 1 {
		t.Errorf("%d submits of one review", n)
	}
	want := w1.Header().Get("Location")
	if w1.Code != http.StatusSeeOther || want == "" {
		t.Fatalf("the first POST: %d %s", w1.Code, w1.Body)
	}
	if w2.Code != http.StatusSeeOther || w2.Header().Get("Location") != want {
		t.Errorf("the second POST: %d %q, want the result of the first %q", w2.Code, w2.Header().Get("Location"), want)
	}
	w3 := e.req("POST", loc, url.Values{"action": {"cancel"}}, nil)
	if w3.Code != http.StatusSeeOther || w3.Header().Get("Location") != want {
		t.Errorf("a cancel after the apply: %d %q", w3.Code, w3.Header().Get("Location"))
	}
	if w := e.req("GET", loc, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
		t.Errorf("the page of a confirmed review: %d %q", w.Code, w.Header().Get("Location"))
	}
	if n := e.f.count("submit"); n != 1 {
		t.Errorf("%d submits of one review", n)
	}
}

// count is the number of calls with the name.
func (f *fake) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == name {
			n++
		}
	}
	return n
}

// GUI-13 (plan 67 B9): an update of a page has the header too (the badge, the session), so that the header does not
// contradict the page.
func TestUpdateHasTheHeader(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/devices", nil, map[string]string{"X-Magrathea-Part": "main"}).Body.String()
	if !strings.Contains(b, `<header class="head">`) || !strings.Contains(b, "1 waiting device") || strings.Contains(b, "<nav") {
		t.Errorf("the update has no header with the badge, or the navigation:\n%s", b)
	}
	if strings.Count(b, `<header class="head">`) != 1 {
		t.Error("more than one header")
	}
}

// waitOnboard is an agent that checks the network: no question yet.
type waitOnboard struct{ fakeOnboard }

func (*waitOnboard) Watch(context.Context, string, uint64) (*localv1.WatchOnboardResponse, error) {
	return &localv1.WatchOnboardResponse{Seq: 1, Notices: []*localv1.OnboardNotice{{Seq: 1, Text: "Checking the network..."}}}, nil
}

// DOCS-FLOWS-14 (plan 67 B9): while the guided join waits, the page says that it works and updates by itself.
func TestJoinWaitShowsProgress(t *testing.T) {
	e := newEnvWith(t, func(o *Options) { o.Onboard = &waitOnboard{} })
	e.login()
	b := e.req("GET", "/join", nil, nil).Body.String()
	if !strings.Contains(b, "Waiting for the network …") || !strings.Contains(b, "This page updates by itself.") ||
		!strings.Contains(b, `data-refresh="5"`) {
		t.Errorf("the join page while it waits:\n%s", b)
	}
}

// GUI-09 (plan 67 B9): a form whose answer is a download says so, so that gui.js gives its buttons back soon (the
// page does not change after a download).
func TestDownloadFormsAreMarked(t *testing.T) {
	names, err := fs.Glob(files, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	re := regexp.MustCompile(`<form[^>]*action="[^"]*(/advanced/backup|/descriptor)"[^>]*>`)
	for _, n := range names {
		b, _ := fs.ReadFile(files, n)
		for _, f := range re.FindAllString(string(b), -1) {
			found++
			if !strings.Contains(f, "data-download") {
				t.Errorf("%s: no data-download: %s", n, f)
			}
		}
	}
	if found < 2 {
		t.Errorf("%d forms of a download", found)
	}
}

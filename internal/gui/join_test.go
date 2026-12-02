package gui

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// fakeOnboard is an agent in the mode "not joined": a question for the input, then the confirmation, then the result.
type fakeOnboard struct {
	mu      sync.Mutex
	answers []string
	started int
}

func (f *fakeOnboard) Start(context.Context, *localv1.StartOnboardRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started++
	return "s1", nil
}

func (f *fakeOnboard) Watch(_ context.Context, _ string, after uint64) (*localv1.WatchOnboardResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch len(f.answers) {
	case 0:
		return &localv1.WatchOnboardResponse{Seq: 1, Question: &localv1.OnboardQuestion{Id: 1, Step: "input", Text: "What did you get?"}}, nil
	case 1:
		return &localv1.WatchOnboardResponse{Seq: 2, Question: &localv1.OnboardQuestion{Id: 2, Step: "confirm", Text: "Join this network?",
			Detail: []string{"Fingerprint:  abcd"}, Default: "no",
			Choices: []*localv1.OnboardChoice{{Value: "yes", Label: "Join"}, {Value: "no", Label: "Cancel"}}}}, nil
	}
	return &localv1.WatchOnboardResponse{Seq: 3, Done: true, Name: "laptop", State: "active",
		Notices: []*localv1.OnboardNotice{{Seq: 3, Text: "The device laptop joined the network."}}}, nil
}

func (f *fakeOnboard) Answer(_ context.Context, _ string, _ uint64, a string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, a)
	return nil
}

func (f *fakeOnboard) Cancel(context.Context, string) error { return nil }

// TestJoinPage (plan 40 step e): the GUI of a device that did not join has only the page "Join a network": the
// question, the confirmation with the fingerprint (the default Cancel), the result; Joined is called after the join.
func TestJoinPage(t *testing.T) {
	ob := &fakeOnboard{}
	joined := make(chan struct{}, 1)
	e := newEnvWith(t, func(o *Options) {
		o.Onboard = ob
		o.Joined = func() { joined <- struct{}{} }
	})
	e.login()
	if w := e.req("GET", "/", nil, nil); w.Code != 303 || !strings.HasSuffix(w.Header().Get("Location"), "/join") {
		t.Fatalf("the start: %d %s", w.Code, w.Header().Get("Location"))
	}
	body := e.req("GET", "/join", nil, nil).Body.String()
	if !strings.Contains(body, "What did you get?") || !strings.Contains(body, `type="file"`) {
		t.Fatalf("the input:\n%s", body)
	}
	if w := e.req("GET", "/devices", nil, nil); w.Code != 404 {
		t.Errorf("an admin page in the join mode: %d", w.Code)
	}
	e.req("POST", "/join", url.Values{"question": {"1"}, "answer": {"MGJ1:ABC"}}, nil)
	body = e.req("GET", "/join", nil, nil).Body.String()
	if !strings.Contains(body, "Fingerprint:  abcd") || !strings.Contains(body, `value="no" checked`) {
		t.Fatalf("the confirmation:\n%s", body)
	}
	e.req("POST", "/join", url.Values{"question": {"2"}, "answer": {"yes"}}, nil)
	body = e.req("GET", "/join", nil, nil).Body.String()
	if !strings.Contains(body, "joined the network") || !strings.Contains(body, "Done.") {
		t.Fatalf("the result:\n%s", body)
	}
	if strings.Join(ob.answers, "|") != "MGJ1:ABC|yes" || ob.started != 1 {
		t.Errorf("the answers %v, %d starts", ob.answers, ob.started)
	}
	<-joined
}

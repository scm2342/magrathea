package edge_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestS267PollAnswerBounded (SR-2026-12-12): long query strings of relayed requests must not make one poll answer
// larger than a node reads (4 MiB): a query longer than the limit gets HTTP 414 and no place; the answer of a poll
// stays below the limit of one answer. Before the fix 5 queries of 900 KiB gave an answer of 4.6 MiB, the node could
// not parse it, and all relayed requests of the network stopped.
func TestS267PollAnswerBounded(t *testing.T) {
	f := newFixture(t)
	if w := f.call(http.MethodPut, "/edge/v1/join.example.org/prod/bundle", f.bundle(1, nil), f.node, "prod"); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	srv := httptest.NewServer(f.e.Handler())
	defer srv.Close()
	get := func(q string) int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/n/prod/oidc/callback?x="+q, nil)
		req.Host = "join.example.org"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(strings.Repeat("a", 64<<10)); code != http.StatusRequestURITooLong {
		t.Errorf("a query of 64 KiB: HTTP %d, want 414", code)
	}
	// 30 back-channel logouts of 60 KiB each wait: 1.8 MiB. One poll answer has at most 1 MiB (and one request).
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/n/prod/oidc/backchannel-logout",
				strings.NewReader("logout_token="+strings.Repeat("c", 60<<10)))
			req.Host = "join.example.org"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
	}
	time.Sleep(time.Second)
	w := f.call(http.MethodPost, "/edge/v1/join.example.org/prod/poll", nil, f.node, "prod")
	if w.Code != http.StatusOK || w.Body.Len() < 60<<10 || w.Body.Len() > 1<<20+128<<10 {
		t.Errorf("poll: HTTP %d, %d bytes (want one or more requests, at most about 1 MiB)", w.Code, w.Body.Len())
	}
	// The rest comes with the next poll.
	w = f.call(http.MethodPost, "/edge/v1/join.example.org/prod/poll", nil, f.node, "prod")
	if w.Code != http.StatusOK || w.Body.Len() < 60<<10 {
		t.Errorf("the second poll: HTTP %d, %d bytes (want the rest)", w.Code, w.Body.Len())
	}
}

package oidcflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestLoopbackState (S-60): a request to the loopback callback with another state does not use the login up; the
// redirect with the state of the login completes it.
func TestLoopbackState(t *testing.T) {
	ports := make(chan uint32, 1)
	begin := func(_ context.Context, flow string, port uint32) (*apiv1.BeginOidcLoginResponse, error) {
		ports <- port
		return &apiv1.BeginOidcLoginResponse{AuthorizationUrl: "https://idp.example.org/auth?client_id=mg&state=good",
			ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
	}
	var states []string
	complete := func(_ context.Context, _ *apiv1.BeginOidcLoginResponse, state, code, _ string) (bool, error) {
		states = append(states, state+"/"+code)
		return false, nil
	}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), Options{}, begin, complete) }()
	base := fmt.Sprintf("http://127.0.0.1:%d%s", <-ports, CallbackPath)
	var resp *http.Response
	var err error
	for range 50 {
		if resp, err = http.Get(base + "?state=bad&code=x"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// S-137 (SR-2026-12-05): a plain 404, as for other paths: no sign of Magrathea for another app of the device.
	if resp.StatusCode != http.StatusNotFound || strings.Contains(string(body), "Magrathea") {
		t.Errorf("another state: %d %q", resp.StatusCode, body)
	}
	resp, err = http.Get(base + "?state=good&code=c")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 || states[0] != "good/c" {
		t.Errorf("the completions: %v", states)
	}
}

// TestWebPollTransient: a poll of the web flow that did not reach the node (the app in the background, the dial
// timed out) does not end the flow; the next poll completes it. Another error ends it.
func TestWebPollTransient(t *testing.T) {
	begin := func(context.Context, string, uint32) (*apiv1.BeginOidcLoginResponse, error) {
		return &apiv1.BeginOidcLoginResponse{IntervalMs: 1, ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
	}
	errs := []error{connect.NewError(connect.CodeDeadlineExceeded, errors.New("dial tcp: i/o timeout")),
		connect.NewError(connect.CodeUnavailable, errors.New("dial tcp: connection refused")), nil}
	n := 0
	complete := func(context.Context, *apiv1.BeginOidcLoginResponse, string, string, string) (bool, error) {
		err := errs[n]
		n++
		return n == 1, err
	}
	if err := Run(context.Background(), Options{Web: true}, begin, complete); err != nil || n != 3 {
		t.Fatalf("transient errors: %v after %d polls", err, n)
	}
	n = 0
	errs = []error{connect.NewError(connect.CodePermissionDenied, errors.New("no")), nil}
	if err := Run(context.Background(), Options{Web: true}, begin, complete); err == nil || n != 1 {
		t.Fatalf("a refusal: %v after %d polls", err, n)
	}
}

package oidcflow

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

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
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("another state: %d", resp.StatusCode)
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

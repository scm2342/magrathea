package devclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestCallLastAnswered (the owner, 2026-12-10: the GUI waited at each call for an overlay address that did not
// answer): the address that answered last comes first for a minute, then the order of the agent again.
func TestCallLastAnswered(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := &Socket{id: &localv1.GetIdentityResponse{Targets: []*localv1.Target{
		{Base: "https://10.87.0.1:4242", NodeId: "nod_1", Overlay: true},
		{Base: "https://n1.example:4242", NodeId: "nod_1"}}}, now: func() time.Time { return now }}
	var tried []string
	call := func() {
		tried = nil
		_ = s.Call(context.Background(), "", func(_ *http.Client, base string) error {
			tried = append(tried, base)
			if base == "https://10.87.0.1:4242" {
				return connect.NewError(connect.CodeUnavailable, errors.New("dial tcp: i/o timeout"))
			}
			return nil
		})
	}
	call()
	if len(tried) != 2 {
		t.Fatalf("the first call: %v", tried)
	}
	call()
	if len(tried) != 1 || tried[0] != "https://n1.example:4242" {
		t.Errorf("the second call: %v", tried)
	}
	now = now.Add(61 * time.Second)
	call()
	if len(tried) != 2 || tried[0] != "https://10.87.0.1:4242" {
		t.Errorf("after a minute: %v", tried)
	}
}

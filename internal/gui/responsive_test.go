package gui

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestDeviceWithoutServerNode (plan 67 B3, GUI-02, GUI-03; the target R1): when no server node answers, the page
// "This device" shows the local state in 500 ms, and a local action does not wait for the calls of the server nodes.
func TestDeviceWithoutServerNode(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.whoBlock = make(chan struct{})
	defer close(e.f.whoBlock)
	start := time.Now()
	body := e.req("GET", "/device", nil, nil).Body.String()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the page took %v", d)
	}
	for _, want := range []string{"laptop", "No server node answered yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	// A second load while the first WhoAmI still waits: no second call, no wait.
	start = time.Now()
	e.req("GET", "/device", nil, nil)
	// A local action while a server call holds the lock.
	e.req("POST", "/device/connection", url.Values{"connected": {"off"}}, nil)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the second load and the local action took %v", d)
	}
	if len(e.f.connected) != 1 {
		t.Fatalf("SetConnected calls: %v", e.f.connected)
	}
}

// TestPageDeadline (plan 67 B3, the target R3): all calls of one page have one deadline; a page of the server nodes
// ends with an error in that time when no server node answers.
func TestPageDeadline(t *testing.T) {
	e := newEnvWith(t, func(o *Options) { o.PageTimeout = 300 * time.Millisecond })
	e.login()
	e.f.whoBlock = make(chan struct{})
	defer close(e.f.whoBlock)
	start := time.Now()
	e.req("GET", "/devices", nil, nil)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the page took %v", d)
	}
}

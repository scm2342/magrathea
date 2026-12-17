package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSocketCaller (plan 52 step c): the agent knows the user of each call of its socket: on Unix the uid of the
// peer, on Windows the SID and the elevation from the token of the pipe client (ADR-0088). The test process is the
// caller and the agent: the caller is the user of the agent.
func TestSocketCaller(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	a := New(Options{Dir: t.TempDir(), Log: quiet, DeadMan: -1, SocketPath: sock})
	got := make(chan caller, 8)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(callerKey{}).(caller)
		name, _ := r.Context().Value(peerKey{}).(string)
		got <- c
		_, _ = io.WriteString(w, name)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- a.serveHandler(ctx, sock, "", h) }()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialSocket(ctx, sock)
	}, DisableKeepAlives: true}}
	call := func() string {
		t.Helper()
		for i := 0; ; i++ {
			resp, err := hc.Post("http://agent/magrathea.local.v1.LocalAgentService/GetStatus", "application/proto", nil)
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d: %s", resp.StatusCode, b)
				}
				return string(b)
			}
			if i > 50 {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	name := call()
	c := <-got
	me := ownUser()
	t.Logf("the caller: %q, %+v", name, c.localUser)
	if c.id != me.id || c.admin != me.admin || name == "" {
		t.Fatalf("the caller %q %+v, want the user of the agent %+v", name, c.localUser, me)
	}
	// Windows (ADR-0088): the user who joined changes; the agent makes the pipe again with the new DACL, and the
	// calls go on. On Unix nothing changes.
	a.mu.Lock()
	a.state = &State{JoinedBy: "S-1-5-21-1-2-3-1001"}
	a.mu.Unlock()
	time.Sleep(5 * time.Second)
	if call(); (<-got).id != me.id {
		t.Fatal("another caller after the change of the user who joined")
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the socket did not stop")
	}
}

// TestJoinedUserRule (plan 52 §4): without polkit and groups (Windows), the user who joined gets the actions that
// polkit gives an active user without the password of an admin; the settings and the actions for another user need
// an administrator. Another user gets nothing; an administrator gets each action.
func TestJoinedUserRule(t *testing.T) {
	a := New(Options{Dir: t.TempDir(), Log: quiet, DeadMan: -1})
	a.authz.pk, a.authz.joinedRule = nil, true
	a.own = localUser{id: "S-1-5-80-1-2-3-4-5"} // the virtual account of the agent
	joined := localUser{id: "S-1-5-21-1-2-3-1001"}
	a.state = &State{JoinedBy: joined.id}
	ctxOf := func(u localUser) context.Context {
		return context.WithValue(withPeer(context.Background(), u.id, u), callerKey{}, caller{localUser: u})
	}
	for _, action := range []string{actionUse, actionJoin, actionSwitch, actionForget, actionGrant} {
		if err := a.authorize(ctxOf(joined), action, false); err != nil {
			t.Errorf("the user who joined, %s: %v", action, err)
		}
	}
	for _, action := range []string{actionSettings, actionSwitchOther, actionForgetOther, actionCredentialOther,
		actionGrantOther} {
		err := a.authorize(ctxOf(joined), action, false)
		if err == nil || !strings.Contains(err.Error(), "Run as administrator") {
			t.Errorf("the user who joined, %s: %v", action, err)
		}
	}
	other := localUser{id: "S-1-5-21-1-2-3-1002"}
	if err := a.authorize(ctxOf(other), actionUse, false); err == nil {
		t.Error("another user")
	}
	admin := localUser{id: "S-1-5-21-1-2-3-1000", admin: true}
	if err := a.authorize(ctxOf(admin), actionGrantOther, false); err != nil {
		t.Errorf("an administrator: %v", err)
	}
	a.authz.joinedRule = false // Unix: polkit and the groups decide, not this rule
	if err := a.authorize(ctxOf(joined), actionUse, false); err == nil {
		t.Error("the rule without joinedRule")
	}
}

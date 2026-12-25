package errtext

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

func TestText(t *testing.T) {
	down := connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:443: connect: connection refused"))
	login := connect.NewError(connect.CodeUnauthenticated, errors.New("login necessary (magrathea login)"))
	stepUp := connect.NewError(connect.CodePermissionDenied, errors.New("step-up necessary (magrathea login -step-up)"))
	role := connect.NewError(connect.CodePermissionDenied, errors.New("the role admin is necessary"))
	missing := connect.NewError(connect.CodeNotFound, errors.New(`no device "x"`))
	for _, c := range []struct {
		err  error
		f    Frontend
		want []string
		not  []string
	}{
		{nil, GUI, []string{""}, nil},
		{down, GUI, []string{"No server node answered. This device continues to operate until its certificate ends. " +
			"Try again; if it stays, tell your admin", "(details: unavailable: dial tcp"}, []string{"magrathea"}},
		{down, CLI, []string{"No server node answered", "magrathea status"}, nil},
		{down, MCP, []string{"No server node answered", "device_status"}, nil},
		{fmt.Errorf("devices: %w", context.DeadlineExceeded), TUI, []string{"No server node answered"}, nil},
		{login, GUI, []string{"login necessary. Log in again", "(details: unauthenticated)"}, []string{"magrathea"}},
		{login, TUI, []string{"Log in with the key L"}, []string{"magrathea login"}},
		{login, CLI, []string{"Log in with magrathea login"}, nil},
		{login, MCP, []string{"the user must run magrathea login in a terminal"}, nil},
		{login, App, []string{"Log in again in Settings, Account"}, nil},
		{stepUp, GUI, []string{"step-up necessary. Do a step-up on the page Account"}, []string{"magrathea"}},
		{stepUp, CLI, []string{"magrathea login -step-up"}, nil},
		{stepUp, TUI, []string{"key L"}, nil},
		{role, GUI, []string{"the role admin is necessary. Your roles do not permit this: ask an owner"}, nil},
		{role, MCP, []string{"whoami shows the roles"}, nil},
		{missing, MCP, []string{`no device "x". A list tool shows the names`}, nil},
		{missing, GUI, []string{`no device "x" (details: not_found)`}, nil},
		{errors.New(`admin: no device "x"`), CLI, []string{`no device "x"`}, []string{"admin:"}},
		{errors.New("credential: the password needs at least 12 characters"), GUI, []string{"the password needs at least 12 characters"}, []string{"credential:"}},
		// The agent socket: the agent, not a server node.
		{connect.NewError(connect.CodeUnavailable, fmt.Errorf("post: %w", Agent(errors.New("dial unix /run/a.sock: no such file")))),
			CLI, []string{"The agent of this device does not answer", "(details: unavailable: post: dial unix"},
			[]string{"server node"}},
		// Joined errors of one cause give one message (GUI-11).
		{errors.Join(fmt.Errorf("devices: %w", down), fmt.Errorf("nodes: %w", down)), GUI,
			[]string{"No server node answered"}, nil},
		{errors.Join(fmt.Errorf("devices: %w", role), errors.New("nodes: broken")), GUI,
			[]string{"devices: the role admin is necessary. Your roles do not permit this", "\nnodes: broken"}, nil},
	} {
		got := Text(c.err, c.f)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("Text(%v, %v) = %q, want %q", c.err, c.f, got, w)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("Text(%v, %v) = %q, has %q", c.err, c.f, got, w)
			}
		}
		if c.err != nil && strings.Count(got, "No server node answered") > 1 {
			t.Errorf("Text(%v) = %q: the same cause twice", c.err, got)
		}
	}
}

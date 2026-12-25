package mcp

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

// TestFriendly (plan 67 B8, MCP-06): each error of a tool tells the AI the next step, not only a missing session.
func TestFriendly(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{connect.NewError(connect.CodeUnauthenticated, errors.New("login necessary (magrathea login)")),
			"the user must run magrathea login in a terminal"},
		{connect.NewError(connect.CodeUnavailable, errors.New("connection refused")), "device_status shows the state"},
		{connect.NewError(connect.CodePermissionDenied, errors.New("the role admin is necessary")),
			"whoami shows the roles"},
		{connect.NewError(connect.CodeNotFound, errors.New(`no device "x"`)), "A list tool shows the names"},
		{errors.New(`admin: no device "x"`), `no device "x"`},
	} {
		got := friendly(c.err).Error()
		if !strings.Contains(got, c.want) || strings.Contains(got, "admin: ") {
			t.Errorf("friendly(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if friendly(nil) != nil {
		t.Error("friendly(nil) is not nil")
	}
}

package gui

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

// TestErrText: an error of a server node shows its message first, then the next step, and the code of the API only
// as a detail at the end.
func TestErrText(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{connect.NewError(connect.CodePermissionDenied, errors.New("admin: the role admin is necessary")),
			"the role admin is necessary. Your roles do not permit this: ask an owner (details: permission_denied)"},
		{connect.NewError(connect.CodePermissionDenied, errors.New("step-up necessary (magrathea login -step-up)")),
			"step-up necessary (magrathea login -step-up). Do a step-up on the page Account (details: permission_denied)"},
		{connect.NewError(connect.CodeFailedPrecondition, errors.New("a step-up is necessary")),
			"a step-up is necessary. Do a step-up on the page Account (details: failed_precondition)"},
		{connect.NewError(connect.CodeFailedPrecondition, errors.New("the device is revoked")),
			"the device is revoked (details: failed_precondition)"},
		{connect.NewError(connect.CodeUnauthenticated, errors.New("no session")),
			"no session. Log in again (details: unauthenticated)"},
		{fmt.Errorf("step-up: %w", connect.NewError(connect.CodeUnavailable, errors.New("connection refused"))),
			"step-up: connection refused. No server node answered: try again; if it stays, refer to the runbooks of the " +
				"guide for admins (details: unavailable)"},
		{connect.NewError(connect.CodeDeadlineExceeded, errors.New("timeout")),
			"timeout. No server node answered: try again; if it stays, refer to the runbooks of the guide for admins " +
				"(details: deadline_exceeded)"},
		{connect.NewError(connect.CodeInvalidArgument, errors.New("admin: no such user.")),
			"no such user (details: invalid_argument)"},
		{errors.New("admin: the agreement of a second node is on already"), "the agreement of a second node is on already"},
		{context.DeadlineExceeded, "context deadline exceeded. No server node answered: try again; if it stays, refer to " +
			"the runbooks of the guide for admins"},
	} {
		if got := errText(c.err); got != c.want {
			t.Errorf("errText(%v):\n got %q\nwant %q", c.err, got, c.want)
		}
	}
}

// TestChangeErrorHasNextStep: a refused change goes back to the page with the message and the next step.
func TestChangeErrorHasNextStep(t *testing.T) {
	e := richEnv(t)
	e.f.stepErr = nil
	e.f.readOnly = ""
	e.f.prepareErr = connect.NewError(connect.CodePermissionDenied, errors.New("admin: the role admin is necessary"))
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	u, _ := url.Parse(loc)
	msg := u.Query().Get("error")
	if !strings.Contains(msg, "the role admin is necessary. Your roles do not permit this: ask an owner") ||
		strings.Contains(msg, "permission_denied: ") || strings.Contains(msg, "admin: ") {
		t.Errorf("the error: %q", msg)
	}
}

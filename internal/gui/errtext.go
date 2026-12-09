package gui

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
)

// errText is the text of an error of a server node or of the client library for the user: the message first (without
// the code of the API and without the prefix "admin: "), then the next step for the code, and the code only as a
// detail at the end.
func errText(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	var ce *connect.Error
	code := connect.CodeUnknown
	if errors.As(err, &ce) {
		code = ce.Code()
		text = strings.Replace(text, ce.Error(), ce.Message(), 1)
	}
	text = strings.TrimSuffix(strings.ReplaceAll(strings.TrimPrefix(text, "admin: "), ": admin: ", ": "), ".")
	next := ""
	switch {
	case ce == nil && errors.Is(err, context.DeadlineExceeded),
		ce != nil && (code == connect.CodeUnavailable || code == connect.CodeDeadlineExceeded):
		next = "No server node answered: try again; if it stays, refer to the runbooks of the guide for admins"
	case ce == nil:
		return text
	case (code == connect.CodePermissionDenied || code == connect.CodeFailedPrecondition) &&
		strings.Contains(strings.ToLower(ce.Message()), "step-up"):
		next = "Do a step-up on the page Account"
	case code == connect.CodePermissionDenied:
		next = "Your roles do not permit this: ask an owner"
	case code == connect.CodeUnauthenticated:
		next = "Log in again"
	}
	if next != "" {
		text += ". " + next
	}
	if ce != nil {
		text += " (details: " + code.String() + ")"
	}
	return text
}

// withHint adds the hint of a handler to the text of errText, unless the text names the step-up already.
func withHint(text, hint string) string {
	if strings.Contains(text, "the page Account") {
		return text
	}
	return text + hint
}

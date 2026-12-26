// Package errtext has the text of an error of a server node or of the client library for a person: the message
// first (without the code of the API, without the prefix "admin: " and without a command of one frontend), then the
// next step in the frontend of the person, and the code only as a detail at the end. All frontends use it, so that
// one cause has one text (plan 67 B8).
package errtext

import (
	"context"
	"errors"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/hint"
)

// Frontend is the frontend that shows the text: it selects the next step.
type Frontend int

const (
	GUI Frontend = iota // the web GUI, also in the Android app
	TUI
	CLI
	MCP // the text is for an AI
	App // the native screens of the Android app
)

// NoServer is the start of the text when no server node answers.
const NoServer = "No server node answered. This device continues to operate until its certificate ends. " +
	"Try again; if it stays, tell your admin"

// ErrAgent marks an error of the connection to the agent of this device (Agent).
var ErrAgent = errors.New("the agent of this device does not answer")

// Agent marks err as an error of the connection to the agent socket: the text then names the agent, not the server
// nodes. The message of err stays the same.
func Agent(err error) error { return agentErr{err} }

type agentErr struct{ err error }

func (e agentErr) Error() string        { return e.err.Error() }
func (e agentErr) Unwrap() error        { return e.err }
func (e agentErr) Is(target error) bool { return target == ErrAgent }

// AgentText is the text when the agent of this device does not answer, with the commands of the platform.
var AgentText = "The agent of this device does not answer. Is the agent running, and " + hint.AgentUsers +
	"? Check it: " + hint.AgentStatus + ". Start it: " + hint.StartAgent

// next is the next step for each cause and frontend.
var next = map[string][5]string{
	"server": {"", "", ". magrathea status shows the state of this device",
		". device_status shows the state of this device; the user checks the connection", ""},
	"login": {"Log in again", "Log in with the key L", "Log in with magrathea login",
		"No valid Magrathea session: the user must run magrathea login in a terminal",
		"Log in again in Settings, Account"},
	"step-up": {"Do a step-up on the page Account", "Log in again with the key L",
		"Do a step-up with magrathea login -step-up",
		"The session has no valid step-up: the user must run magrathea login -step-up in a terminal",
		"Do a step-up in Settings, Account"},
	"role": {"Your roles do not permit this: ask an owner", "Your roles do not permit this: ask an owner",
		"Your roles do not permit this: ask an owner",
		"The roles of the user of this session do not permit this: whoami shows the roles",
		"Your roles do not permit this: ask an owner"},
	"missing": {"", "", "", "A list tool shows the names", ""},
}

// commands are the commands of the CLI that older server nodes add to their messages: the next step replaces them.
var commands = []string{" (magrathea login -step-up)", " (magrathea login)", ": magrathea login"}

// Text is the text of err for a person in the frontend f. Joined errors (errors.Join) give one line each; when no
// server node answers, the text says it one time.
func Text(err error, f Frontend) string {
	if err == nil {
		return ""
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var lines []string
		for _, e := range j.Unwrap() {
			if noServer(e) && !errors.Is(e, ErrAgent) {
				return serverText(e, f)
			}
			if t := Text(e, f); t != "" && !slices.Contains(lines, t) {
				lines = append(lines, t)
			}
		}
		return strings.Join(lines, "\n")
	}
	if errors.Is(err, ErrAgent) {
		return AgentText + " (details: " + clean(message(err)) + ")"
	}
	if noServer(err) {
		return serverText(err, f)
	}
	text := message(err)
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return clean(text)
	}
	text = clean(strings.Replace(text, ce.Error(), ce.Message(), 1))
	cause := ""
	switch code := ce.Code(); {
	case (code == connect.CodePermissionDenied || code == connect.CodeFailedPrecondition) &&
		strings.Contains(strings.ToLower(ce.Message()), "step-up"):
		cause = "step-up"
	case code == connect.CodePermissionDenied:
		cause = "role"
	case code == connect.CodeUnauthenticated:
		cause = "login"
	case code == connect.CodeNotFound:
		cause = "missing"
	}
	if s := next[cause][f]; s != "" {
		text += ". " + s
	}
	return text + " (details: " + ce.Code().String() + ")"
}

// NoServerAnswer tells whether err says that no server node answered.
func NoServerAnswer(err error) bool {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return slices.ContainsFunc(j.Unwrap(), noServer)
	}
	return noServer(err)
}

func noServer(err error) bool {
	if errors.Is(err, ErrAgent) {
		return false
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Code() == connect.CodeUnavailable || ce.Code() == connect.CodeDeadlineExceeded
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// lastAddress is an error of each address of a call (internal/agent): its text names each address.
type lastAddress interface {
	error
	LastAddress() error
}

// message is the text of err; the text of an error of each address is only the error of the last address (a person
// gets the same text as before; the log has the full list).
func message(err error) string {
	text := err.Error()
	var l lastAddress
	if errors.As(err, &l) {
		text = strings.Replace(text, l.Error(), l.LastAddress().Error(), 1)
	}
	return text
}

func serverText(err error, f Frontend) string {
	text := NoServer + next["server"][f]
	var ce *connect.Error
	if errors.As(err, &ce) {
		return text + " (details: " + ce.Code().String() + ": " + ce.Message() + ")"
	}
	return text
}

// clean removes the prefix "admin: " of the client library, a command of the CLI and the final full stop.
func clean(text string) string {
	text = strings.ReplaceAll(strings.TrimPrefix(text, "admin: "), ": admin: ", ": ")
	text = strings.ReplaceAll(strings.TrimPrefix(text, "credential: "), ": credential: ", ": ") // the package prefix
	for _, c := range commands {
		text = strings.ReplaceAll(text, c, "")
	}
	return strings.TrimSuffix(text, ".")
}

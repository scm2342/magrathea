package admin

// The client of the guided onboarding of the agent socket (plan 40, ADR-0065): it needs no identity of the device
// (the agent is in the mode "not joined").

import (
	"context"
	"net"
	"net/http"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// OnboardSocket is the agent socket for the guided onboarding.
type OnboardSocket struct {
	local localv1connect.LocalAgentServiceClient
}

// DialOnboard returns the onboarding client of the socket at path (it does not connect yet).
func DialOnboard(path string) *OnboardSocket {
	h := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	return &OnboardSocket{local: localv1connect.NewLocalAgentServiceClient(h, "http://agent")}
}

// NotJoined reports whether the agent is in the mode "not joined".
func (s *OnboardSocket) NotJoined(ctx context.Context) (bool, error) {
	r, err := s.local.GetStatus(ctx, connect.NewRequest(&localv1.GetStatusRequest{}))
	if err != nil {
		return false, err
	}
	return r.Msg.GetNotJoined(), nil
}

// Start starts the guided onboarding.
func (s *OnboardSocket) Start(ctx context.Context, req *localv1.StartOnboardRequest) (string, error) {
	r, err := s.local.StartOnboard(ctx, connect.NewRequest(req))
	if err != nil {
		return "", err
	}
	return r.Msg.GetSession(), nil
}

// Watch waits for a change after the sequence number after (at most 30 s).
func (s *OnboardSocket) Watch(ctx context.Context, session string, after uint64) (*localv1.WatchOnboardResponse, error) {
	r, err := s.local.WatchOnboard(ctx, connect.NewRequest(&localv1.WatchOnboardRequest{Session: session, After: after}))
	if err != nil {
		return nil, err
	}
	return r.Msg, nil
}

// Answer answers the open question.
func (s *OnboardSocket) Answer(ctx context.Context, session string, question uint64, answer string) error {
	_, err := s.local.AnswerOnboard(ctx, connect.NewRequest(&localv1.AnswerOnboardRequest{Session: session,
		Question: question, Answer: answer}))
	return err
}

// Cancel stops the guided onboarding.
func (s *OnboardSocket) Cancel(ctx context.Context, session string) error {
	_, err := s.local.CancelOnboard(ctx, connect.NewRequest(&localv1.CancelOnboardRequest{Session: session}))
	return err
}

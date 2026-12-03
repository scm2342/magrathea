package mobile

// The guided onboarding in the Android app (plan 40 step d, ADR-0065): the engine of internal/onboard in the Go core;
// the app shows its questions and notices (JSON) and gives the answers. The login with an IdP goes through the edge
// first (question 272), the access request continues when the app opens again (question 276).

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/onboard"
)

// onboardJSON is the state of the guided onboarding for the app.
type onboardJSON struct {
	Seq      uint64        `json:"seq"`
	Question *questionJSON `json:"question,omitempty"`
	Notices  []noticeJSON  `json:"notices,omitempty"`
	Done     bool          `json:"done"`
	Error    string        `json:"error,omitempty"`
	Result   resultJSON    `json:"result"`
}

type resultJSON struct {
	DeviceID         string `json:"deviceId,omitempty"`
	Name             string `json:"name,omitempty"`
	State            string `json:"state,omitempty"`
	VerificationCode string `json:"verificationCode,omitempty"`
}

type questionJSON struct {
	ID       uint64       `json:"id"`
	Step     string       `json:"step"`
	Text     string       `json:"text"`
	Choices  []choiceJSON `json:"choices,omitempty"`
	Default  string       `json:"default,omitempty"`
	Detail   []string     `json:"detail,omitempty"`
	Optional bool         `json:"optional,omitempty"`
}

type noticeJSON struct {
	Seq  uint64 `json:"seq"`
	Step string `json:"step"`
	Text string `json:"text"`
	URL  string `json:"url,omitempty"`
	Code string `json:"code,omitempty"`
}

// OnboardPending reports whether an access request of an earlier join waits (the app opens the guided onboarding at
// its start, which continues it).
func (c *Core) OnboardPending() bool {
	_, ok := agent.New(c.options()).Pending()
	return ok
}

// ScanAccepted reports whether the text of a scanned QR code is an invitation that OnboardStart takes (plan 40
// section 3.5): the join text MGJ1:, a join link (https://<edge>/j#v1.<descriptor>) or an invitation without a token
// (https://<edge>/n/<network>/j). The scanner of the app continues to scan after other codes, with a hint.
func (c *Core) ScanAccepted(text string) bool {
	switch onboard.Classify(text, nil) {
	case onboard.KindText, onboard.KindLink, onboard.KindInvite:
		return true
	}
	return false
}

// OnboardStart starts the guided onboarding: input is a scanned QR code, a pasted text, the content of a join file,
// a link or a domain (empty: the engine asks for it); name is the default name of the device.
func (c *Core) OnboardStart(input, name string) error {
	if c.Enrolled() {
		return errors.New("this device already joined a network")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.onboard != nil && !c.onboard.Done() {
		c.onboard.Cancel()
	}
	a := agent.New(c.options())
	c.onboard = onboard.Start(a.OnboardEnv("android", nil, nil),
		onboard.Options{Input: input, Name: name, Browser: true, PreferWeb: true}, nil)
	return nil
}

// choiceJSON is a choice of a question with the keys of JoinScreen.kt (the struct of the engine has no JSON tags:
// in 0.32 the app got "Value" and "Label" and showed choices without a text).
type choiceJSON struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// OnboardWait returns the state (JSON) after a change after the sequence number after, at most waitMs later.
func (c *Core) OnboardWait(after, waitMs int64) (string, error) {
	c.mu.Lock()
	s := c.onboard
	c.mu.Unlock()
	if s == nil {
		return "", errors.New("no guided onboarding runs")
	}
	snap := s.Watch(context.Background(), uint64(max(after, 0)), time.Duration(waitMs)*time.Millisecond)
	out := onboardJSON{Seq: snap.Seq, Done: snap.Done, Error: snap.Err, Result: resultJSON{DeviceID: snap.Result.DeviceID,
		Name: snap.Result.Name, State: snap.Result.State, VerificationCode: snap.Result.VerificationCode}}
	if q := snap.Question; q != nil {
		out.Question = &questionJSON{ID: q.ID, Step: string(q.Step), Text: q.Text, Default: q.Default,
			Detail: q.Detail, Optional: q.Optional}
		for _, c := range q.Choices {
			out.Question.Choices = append(out.Question.Choices, choiceJSON{Value: c.Value, Label: c.Label})
		}
	}
	for _, n := range snap.Notices {
		out.Notices = append(out.Notices, noticeJSON{Seq: n.Seq, Step: string(n.Step), Text: n.Text, URL: n.URL, Code: n.Code})
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// OnboardAnswer answers the open question id.
func (c *Core) OnboardAnswer(id int64, answer string) error {
	c.mu.Lock()
	s := c.onboard
	c.mu.Unlock()
	if s == nil {
		return errors.New("no guided onboarding runs")
	}
	return s.Answer(uint64(id), answer)
}

// OnboardCancel stops the guided onboarding (an access request that waits stays: it continues at the next start).
func (c *Core) OnboardCancel() {
	c.mu.Lock()
	s := c.onboard
	c.onboard = nil
	c.mu.Unlock()
	if s != nil {
		s.Cancel()
	}
}

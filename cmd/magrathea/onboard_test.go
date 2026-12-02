package main

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/onboard"
)

// TestTermUI (plan 40 step a): the questions of the engine in a terminal: a choice by number and the default, a
// question with a default, the confirmation (only y or yes joins), and the notices with the link and the code.
func TestTermUI(t *testing.T) {
	var out bytes.Buffer
	ui := &termUI{in: bufio.NewReader(strings.NewReader("\n9\n2\n\nphone\nyes\nn\n")), out: &out}
	ctx := context.Background()
	q := onboard.Question{Step: onboard.StepMethod, Text: "How?", Default: "oidc",
		Choices: []onboard.Choice{{Value: "oidc", Label: "Log in"}, {Value: "request", Label: "Ask"}}}
	if a, err := ui.Ask(ctx, q); err != nil || a != "oidc" {
		t.Errorf("the default choice: %q %v", a, err)
	}
	if a, err := ui.Ask(ctx, q); err != nil || a != "request" { // 9 is refused, then 2
		t.Errorf("a choice by number: %q %v", a, err)
	}
	if a, err := ui.Ask(ctx, onboard.Question{Step: onboard.StepName, Text: "Name", Default: "laptop"}); err != nil || a != "" {
		t.Errorf("an empty answer (the engine takes the default): %q %v", a, err)
	}
	if a, _ := ui.Ask(ctx, onboard.Question{Step: onboard.StepName, Text: "Name"}); a != "phone" {
		t.Errorf("an answer: %q", a)
	}
	confirm := onboard.Question{Step: onboard.StepConfirm, Text: "Join?", Detail: []string{"Fingerprint:  abcd"}}
	if a, _ := ui.Ask(ctx, confirm); a != "yes" {
		t.Errorf("yes: %q", a)
	}
	if a, _ := ui.Ask(ctx, confirm); a != "no" {
		t.Errorf("n: %q", a)
	}
	ui.Tell(onboard.Notice{Step: onboard.StepWait, Text: "Tell the code.", Code: "1234 5678"})
	for _, want := range []string{"1) Log in", "Your choice [1]", "Give a number from 1 to 2", "Name [laptop]", "Fingerprint:  abcd",
		"Join? [y/N]", "Code: 1234 5678"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("without %q:\n%s", want, out.String())
		}
	}
	// The end of the input: an error, not an endless loop.
	ui = &termUI{in: bufio.NewReader(strings.NewReader("")), out: &out}
	if _, err := ui.Ask(ctx, q); err == nil {
		t.Error("no error at the end of the input")
	}
}

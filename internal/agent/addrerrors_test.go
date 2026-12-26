package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/errtext"
)

// TestAddrErrorsText (plan 69 §6): each address with its error, in the order of the tries; equal texts once; the
// limits of each text and of the full text.
func TestAddrErrorsText(t *testing.T) {
	e1 := connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:443: i/o timeout"))
	e2 := connect.NewError(connect.CodeUnavailable, errors.New("no route"))
	e := addrErrors{{"https://a", e1}, {"https://b", e2}, {"https://c", e2}}
	want := "each address failed: https://a: unavailable: dial tcp 192.0.2.1:443: i/o timeout; " +
		"https://b, https://c: unavailable: no route"
	if got := e.Error(); got != want {
		t.Fatalf("text\n got %q\nwant %q", got, want)
	}
	long := errors.New(strings.Repeat("ä", 500))
	var many addrErrors
	for i := range 10 {
		many = append(many, addrError{fmt.Sprintf("https://n%d", i), fmt.Errorf("%d: %w", i, long)})
	}
	s := many.Error()
	if len(s) > addrErrorsMax || !strings.HasSuffix(s, "…") || !strings.Contains(s, "https://n0: 0: ") {
		t.Fatalf("full text: %d bytes, %q…", len(s), s[:80])
	}
	if first := strings.Split(s, "; ")[0]; len([]rune(first)) > len("each address failed: https://n0: ")+addrErrorMax {
		t.Fatalf("one address has %d characters", len([]rune(first)))
	}
}

// TestAddrErrorsClassify: the error of each address classifies as the error of the last address (the result before
// plan 69): connect.CodeOf, errors.Is, retryable, longPollEnded, and the text and the class of internal/errtext.
func TestAddrErrorsClassify(t *testing.T) {
	ctx := context.Background()
	cases := []error{
		connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 10.87.0.1:443: connect: network is unreachable")),
		connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded),
		connect.NewError(connect.CodeUnknown, errors.New("EOF")),
		context.DeadlineExceeded,
	}
	first := connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:443: i/o timeout"))
	ended, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	for _, last := range cases {
		e := addrErrors{{"https://a", first}, {"https://b", last}}.result(nil)
		wrapped := fmt.Errorf("agent: status: %w", e)
		before := fmt.Errorf("agent: status: %w", last)
		if !strings.Contains(e.Error(), "https://a") || !strings.Contains(e.Error(), "https://b") {
			t.Errorf("text without both addresses: %q", e)
		}
		if connect.CodeOf(e) != connect.CodeOf(last) || !errors.Is(e, last) {
			t.Errorf("%v: code %v, want %v", last, connect.CodeOf(e), connect.CodeOf(last))
		}
		if retryable(ctx, e) != retryable(ctx, last) || longPollEnded(ctx, ended, e) != longPollEnded(ctx, ended, last) {
			t.Errorf("%v: retryable or longPollEnded changed", last)
		}
		for _, f := range []errtext.Frontend{errtext.GUI, errtext.TUI, errtext.CLI, errtext.MCP, errtext.App} {
			if g, w := errtext.Text(wrapped, f), errtext.Text(before, f); g != w {
				t.Errorf("errtext.Text\n got %q\nwant %q", g, w)
			}
		}
		if errtext.NoServerAnswer(wrapped) != errtext.NoServerAnswer(before) {
			t.Errorf("%v: NoServerAnswer changed", last)
		}
	}
	// One address: its error without a change.
	if e := (addrErrors{{"https://a", first}}).result(nil); e != first {
		t.Fatalf("one address: %v", e)
	}
	none := errors.New("no address")
	if e := (addrErrors{}).result(none); e != none {
		t.Fatalf("no address: %v", e)
	}
}

// TestCallEachAddressError: when each address fails, the error of the call names each address; the code is that of
// the last address.
func TestCallEachAddressError(t *testing.T) {
	x, y := &pollNode{fail: true}, &pollNode{fail: true}
	tx, ty := startPollNode(t, x, "nod_x"), startPollNode(t, y, "nod_y")
	a := pollAgent(t, tx, ty)
	err := a.newClient().agentCallOnce(context.Background(), func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
		return err
	})
	if !strings.Contains(err.Error(), tx.base) || !strings.Contains(err.Error(), ty.base) ||
		connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("error of the call: %v", err)
	}
	t.Logf("error of the call: %v", err)
}

// TestLocalUnavailable (SR-2026-12-26b, S-583): the local service gives the frontends the error of the last address,
// not the list of addrErrors.
func TestLocalUnavailable(t *testing.T) {
	last := connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 10.87.0.1:8443: connect: network is unreachable"))
	err := localUnavailable(addrErrors{{"https://n1:8443", errors.New("connection refused")}, {"https://10.87.0.1:8443", last}})
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeUnavailable || strings.Contains(ce.Message(), "each address") ||
		!strings.Contains(ce.Message(), "network is unreachable") {
		t.Errorf("%v", err)
	}
	if err := localUnavailable(errors.New("x")); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("one error: %v", err)
	}
}

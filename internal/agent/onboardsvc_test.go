package agent

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// socketClient is a client of the agent socket at path.
func socketClient(path string) localv1connect.LocalAgentServiceClient {
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}}
	return localv1connect.NewLocalAgentServiceClient(hc, "http://agent")
}

// TestNotJoined (plan 40 step b, ADR-0065): before the join, the socket says "not joined" and refuses the other calls;
// the guided onboarding through the socket joins the device (the questions of the engine, the answers of the user);
// then the same socket serves the joined device (GetIdentity). A wrong question ID is refused; a second join while
// one runs is refused.
func TestNotJoined(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	a := New(Options{Dir: dir, Log: quiet, DeadMan: -1, SocketPath: sock})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ran := make(chan error, 1)
	go func() { ran <- a.Run(ctx) }()
	c := socketClient(sock)
	var st *connect.Response[localv1.GetStatusResponse]
	for i := 0; ; i++ {
		var err error
		if st, err = c.GetStatus(ctx, connect.NewRequest(&localv1.GetStatusRequest{})); err == nil {
			break
		}
		if i > 50 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !st.Msg.GetNotJoined() {
		t.Fatal("the status does not say: not joined")
	}
	if _, err := c.GetIdentity(ctx, connect.NewRequest(&localv1.GetIdentityRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("GetIdentity before the join: %v", err)
	}
	start, err := c.StartOnboard(ctx, connect.NewRequest(&localv1.StartOnboardRequest{Input: n.joinText, Name: "laptop"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartOnboard(ctx, connect.NewRequest(&localv1.StartOnboardRequest{})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("a second join: %v", err)
	}
	session := start.Msg.GetSession()
	var after uint64
	answers := map[string]string{"name": "", "confirm": "yes"}
	for {
		w, err := c.WatchOnboard(ctx, connect.NewRequest(&localv1.WatchOnboardRequest{Session: session, After: after}))
		if err != nil {
			t.Fatal(err)
		}
		after = w.Msg.GetSeq()
		if w.Msg.GetDone() {
			if w.Msg.GetError() != "" || w.Msg.GetState() != "active" || w.Msg.GetName() != "laptop" {
				t.Fatalf("the result: %v", w.Msg)
			}
			break
		}
		q := w.Msg.GetQuestion()
		if q == nil {
			continue
		}
		ans, ok := answers[q.GetStep()]
		if !ok {
			t.Fatalf("an unexpected question: %v", q)
		}
		if _, err := c.AnswerOnboard(ctx, connect.NewRequest(&localv1.AnswerOnboardRequest{Session: session,
			Question: q.GetId() + 100, Answer: ans})); err == nil {
			t.Error("an answer to a question that is not open")
		}
		if _, err := c.AnswerOnboard(ctx, connect.NewRequest(&localv1.AnswerOnboardRequest{Session: session,
			Question: q.GetId(), Answer: ans})); err != nil {
			t.Fatal(err)
		}
	}
	// The same socket, now the service of the joined device (a call waits for the switch).
	id, err := c.GetIdentity(ctx, connect.NewRequest(&localv1.GetIdentityRequest{}))
	if err != nil || id.Msg.GetDeviceId() == "" {
		t.Fatalf("GetIdentity after the join: %v %v", id, err)
	}
	if _, err := c.StartOnboard(ctx, connect.NewRequest(&localv1.StartOnboardRequest{})); err == nil {
		t.Error("a second onboarding after the join")
	}
	cancel()
	select {
	case <-ran:
	case <-time.After(30 * time.Second):
		t.Fatal("the agent did not stop")
	}
	if _, err := os.Stat(filepath.Join(dir, "agent.json")); err != nil {
		t.Errorf("no state after the join: %v", err)
	}
}

// TestOnboardRunAbandoned (S-50): a run without a watch for 2 minutes, or with a question open for 15 minutes, is
// abandoned; a watched run is not; an ended run is not.
func TestOnboardRunAbandoned(t *testing.T) {
	now := time.Now()
	r := &onboardRun{watched: now, ended: make(chan struct{})}
	if r.abandoned(now.Add(time.Minute)) {
		t.Error("watched a minute ago: abandoned")
	}
	if !r.abandoned(now.Add(3 * time.Minute)) {
		t.Error("no watch for 3 minutes: not abandoned")
	}
	r.watched, r.asked, r.question = now.Add(16*time.Minute), now, &localv1.OnboardQuestion{Id: 1}
	if !r.abandoned(now.Add(16 * time.Minute)) {
		t.Error("a question open for 16 minutes: not abandoned")
	}
	r.done = true
	if r.abandoned(now.Add(time.Hour)) {
		t.Error("an ended run is abandoned")
	}
}

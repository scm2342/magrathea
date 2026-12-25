package gui

// The guided onboarding in the web GUI (plan 40 step e, ADR-0065): on a device that did not join, the GUI serves only
// the page "Join a network": the questions of the engine in the agent (the mode "not joined") and the answers of the
// user. The GUI runs as the user: it takes a join file as an upload and sends its content (the agent never reads a
// file of the user).

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/onboard"
)

// Onboard is the agent socket for the guided onboarding (admin.OnboardSocket).
type Onboard interface {
	Start(ctx context.Context, req *localv1.StartOnboardRequest) (string, error)
	Watch(ctx context.Context, session string, after uint64) (*localv1.WatchOnboardResponse, error)
	Answer(ctx context.Context, session string, question uint64, answer string) error
	Cancel(ctx context.Context, session string) error
}

// joinState is the guided onboarding of this GUI.
type joinState struct {
	mu       sync.Mutex
	session  string
	seq      uint64
	question *localv1.OnboardQuestion
	notices  []*localv1.OnboardNotice
	result   *localv1.WatchOnboardResponse
	err      string
	once     sync.Once
}

type joinPage struct {
	Question *localv1.OnboardQuestion
	Notices  []*localv1.OnboardNotice
	Result   *localv1.WatchOnboardResponse
	// ResultText is the sentence of the result, the same in each frontend (plan 67 B10, DOCS-FLOWS-11).
	ResultText string
	Error      string
}

func (s *Server) joinRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/join", http.StatusSeeOther) })
	mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/join", http.StatusSeeOther) })
	mux.HandleFunc("GET /join", s.joinPage)
	mux.HandleFunc("POST /join", s.joinAnswer)
	mux.HandleFunc("POST /join/cancel", s.joinCancel)
}

// joinUpdate starts the onboarding when it does not run, and takes the changes of the agent (a short wait).
func (s *Server) joinUpdate(r *http.Request) {
	j := &s.join
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.result != nil {
		return
	}
	if j.session == "" {
		ctx, cancel := context.WithTimeout(r.Context(), s.o.Timeout)
		id, err := s.o.Onboard.Start(ctx, &localv1.StartOnboardRequest{Browser: true})
		cancel()
		if err != nil {
			j.err = err.Error()
			return
		}
		j.session, j.err = id, ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond) // a short wait: the page shows the state
	resp, err := s.o.Onboard.Watch(ctx, j.session, j.seq)
	cancel()
	if err != nil {
		if r.Context().Err() == nil && ctx.Err() == nil {
			j.err = err.Error()
		}
		return
	}
	j.seq, j.question, j.err = resp.GetSeq(), resp.GetQuestion(), ""
	j.notices = append(j.notices, resp.GetNotices()...)
	if resp.GetDone() {
		j.result, j.question = resp, nil
		if resp.GetError() == "" && s.o.Joined != nil {
			j.once.Do(func() { go func() { time.Sleep(2 * time.Second); s.o.Joined() }() })
		}
	}
}

func (s *Server) joinPage(w http.ResponseWriter, r *http.Request) {
	s.joinUpdate(r)
	j := &s.join
	j.mu.Lock()
	page := joinPage{Question: j.question, Notices: j.notices, Result: j.result, Error: j.err}
	if r := j.result; r != nil {
		page.ResultText = onboard.ResultText(onboard.Result{Name: r.GetName(), State: r.GetState(),
			VerificationCode: r.GetVerificationCode()})
	}
	j.mu.Unlock()
	d := &pageData{Title: "Join a network", Tab: "join", Notice: r.URL.Query().Get("notice"), Page: page,
		Refresh: refreshIf(page.Question == nil && page.Result == nil, refreshLive)}
	s.pages.renderStatus(w, r, "join", d, http.StatusOK)
}

func (s *Server) joinAnswer(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 10); err != nil && err != http.ErrNotMultipart {
		fail(w, r, "/join", "The answer: "+errText(err))
		return
	}
	q, _ := strconv.ParseUint(r.PostFormValue("question"), 10, 64)
	answer := r.PostFormValue("answer")
	// A join file of the user: its content (at most 64 KiB).
	if f, _, err := r.FormFile("file"); err == nil {
		b, err := io.ReadAll(io.LimitReader(f, 64<<10))
		f.Close()
		if err == nil && len(b) > 0 {
			answer = strings.TrimSpace(string(b))
		}
	}
	j := &s.join
	j.mu.Lock()
	session := j.session
	j.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), s.o.Timeout)
	defer cancel()
	if err := s.o.Onboard.Answer(ctx, session, q, answer); err != nil {
		fail(w, r, "/join", "The answer: "+errText(err))
		return
	}
	redirect(w, r, "/join", "")
}

func (s *Server) joinCancel(w http.ResponseWriter, r *http.Request) {
	j := &s.join
	j.mu.Lock()
	session := j.session
	j.session, j.seq, j.question, j.notices, j.result = "", 0, nil, nil, nil
	j.mu.Unlock()
	if session != "" {
		ctx, cancel := context.WithTimeout(r.Context(), s.o.Timeout)
		_ = s.o.Onboard.Cancel(ctx, session)
		cancel()
	}
	redirect(w, r, "/join", "The join was cancelled.")
}

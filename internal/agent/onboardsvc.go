package agent

// The agent in the mode "not joined" (plan 40 step b, ADR-0065): before the join, the agent serves only the guided
// onboarding on its socket. The members of the group of the socket can start a join (the right to join); only the
// user who started it can watch, answer or cancel it. When the device joined (by the onboarding or by another join,
// for example the declarative join), the agent loads the state, the socket switches to the service of the joined
// device, and Run continues (awaitJoin).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	"github.com/scm2342/magrathea/internal/onboard"
)

// errNotJoined: a call that needs the state, while the device did not join.
var errNotJoined = connect.NewError(connect.CodeFailedPrecondition,
	errors.New("this device did not join a network yet: magrathea join, or the page \"Join a network\""))

// errJoined: an onboarding call after the join.
var errJoined = connect.NewError(connect.CodeFailedPrecondition, errors.New("this device already joined a network"))

// watchWait is the longest wait of WatchOnboard and of WatchStatus in the mode "not joined".
const watchWait = 30 * time.Second

// onboardRun is one guided onboarding: the engine runs in its own goroutine; the UI of the engine waits for the answers
// of the socket.
type onboardRun struct {
	mu       sync.Mutex
	id       string
	uid      uint32
	seq      uint64
	question *localv1.OnboardQuestion
	answers  chan answer
	notices  []*localv1.OnboardNotice
	done     bool
	err      string
	result   onboard.Result
	changed  chan struct{} // closed at each change
	cancel   context.CancelFunc
	ended    chan struct{} // closed when the engine returned
	watched  time.Time     // the last WatchOnboard (S-50)
	asked    time.Time     // the time of the open question
}

// Limits of an abandoned session (S-50): no watch for watchIdle (a frontend watches each 30 s), or an open question
// for questionIdle.
const (
	watchIdle    = 2 * time.Minute
	questionIdle = 15 * time.Minute
)

// abandoned reports whether no frontend watched the run for watchIdle, or its question is open for questionIdle.
func (r *onboardRun) abandoned(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return false
	}
	return now.Sub(r.watched) > watchIdle || (r.question != nil && now.Sub(r.asked) > questionIdle)
}

type answer struct {
	question uint64
	text     string
}

// bump marks a change (the caller holds mu).
func (r *onboardRun) bump() {
	r.seq++
	close(r.changed)
	r.changed = make(chan struct{})
}

func (r *onboardRun) Ask(ctx context.Context, q onboard.Question) (string, error) {
	r.mu.Lock()
	r.seq++
	id := r.seq
	pq := &localv1.OnboardQuestion{Id: id, Step: string(q.Step), Text: q.Text, Default: q.Default, Detail: q.Detail,
		Optional: q.Optional}
	for _, c := range q.Choices {
		pq.Choices = append(pq.Choices, &localv1.OnboardChoice{Value: c.Value, Label: c.Label})
	}
	r.question = pq
	r.asked = time.Now()
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case a := <-r.answers:
			if a.question != id {
				continue // an answer to an older question
			}
			r.mu.Lock()
			r.question = nil
			r.bump()
			r.mu.Unlock()
			return a.text, nil
		}
	}
}

func (r *onboardRun) Tell(n onboard.Notice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	r.notices = append(r.notices, &localv1.OnboardNotice{Seq: r.seq, Step: string(n.Step), Text: n.Text, Url: n.URL,
		Code: n.Code})
	close(r.changed)
	r.changed = make(chan struct{})
}

// notJoined is the state of the mode "not joined".
type notJoined struct {
	a      *Agent
	mu     sync.Mutex
	run    *onboardRun
	joined chan struct{} // closed when the onboarding joined the device
	once   sync.Once
}

// switchHandler is the handler of the agent socket of a device that did not join: the onboarding service first, then
// (after the join and the load of the state) the service of the joined device. A request that comes when agent.json
// exists but the switch is not done waits for it (at most 10 s): a client never gets "not joined" after a join. The
// onboarding calls always go to the onboarding service (the frontend gets the result of its join).
type switchHandler struct {
	onboard  http.Handler
	cur      atomic.Pointer[http.Handler]
	joinedFn func() bool
	trigger  chan struct{}
	switched chan struct{}
}

func (h *switchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "Onboard") {
		h.onboard.ServeHTTP(w, r)
		return
	}
	select {
	case <-h.switched:
	default:
		if h.joinedFn() {
			select {
			case h.trigger <- struct{}{}:
			default:
			}
			select {
			case <-h.switched:
			case <-time.After(10 * time.Second):
			case <-r.Context().Done():
			}
		}
	}
	(*h.cur.Load()).ServeHTTP(w, r)
}

// awaitJoin serves the agent socket for its whole life; until the device joined, with the onboarding service (the
// mode "not joined"). When agent.json exists, it loads the state, switches the socket to the service of the joined
// device, and returns (ctx ended: nil, and the state is not loaded).
func (a *Agent) awaitJoin(ctx context.Context) error {
	nj := &notJoined{a: a, joined: make(chan struct{})}
	_, onboardH := localv1connect.NewLocalAgentServiceHandler(&notJoinedService{nj: nj})
	sw := &switchHandler{onboard: onboardH, trigger: make(chan struct{}, 1), switched: make(chan struct{}),
		joinedFn: func() bool { _, err := os.Stat(a.path("agent.json")); return err == nil }}
	sw.cur.Store(&onboardH)
	go func() {
		if err := a.serveHandler(ctx, a.opt.SocketPath, a.opt.SocketGroup, sw); err != nil {
			a.log.Error("agent socket", "error", err)
		}
	}()
	a.log.Info("the device did not join: the agent offers the guided onboarding on its socket")
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-nj.joined:
		case <-sw.trigger:
		case <-tick.C:
		}
		if !sw.joinedFn() {
			continue
		}
		a.state = nil
		if err := a.Load(); err != nil {
			return err
		}
		_, h := localv1connect.NewLocalAgentServiceHandler(&localService{a})
		sw.cur.Store(&h)
		close(sw.switched)
		a.log.Info("the device joined: the agent starts")
		return nil
	}
}

// notJoinedService is the socket in the mode "not joined": the status says it; the onboarding calls; the other calls
// refuse.
type notJoinedService struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
	nj *notJoined
}

func (s *notJoinedService) GetStatus(ctx context.Context, _ *connect.Request[localv1.GetStatusRequest]) (*connect.Response[localv1.GetStatusResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.GetStatusResponse{NotJoined: true}), nil
}

func (s *notJoinedService) WatchStatus(ctx context.Context, _ *connect.Request[localv1.WatchStatusRequest]) (*connect.Response[localv1.WatchStatusResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	select { // no busy loop of a frontend: wait for the join or the time
	case <-ctx.Done():
	case <-s.nj.joined:
	case <-time.After(watchWait):
	}
	return connect.NewResponse(&localv1.WatchStatusResponse{Status: &localv1.GetStatusResponse{NotJoined: true}}), nil
}

func (s *notJoinedService) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	return nil, errNotJoined
}

func (s *notJoinedService) StartOnboard(ctx context.Context, req *connect.Request[localv1.StartOnboardRequest]) (*connect.Response[localv1.StartOnboardResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	uid, _ := ctx.Value(peerUIDKey{}).(uint32)
	nj := s.nj
	if _, err := os.Stat(nj.a.path("agent.json")); err == nil {
		return nil, errJoined
	}
	nj.mu.Lock()
	defer nj.mu.Unlock()
	if r := nj.run; r != nil {
		r.mu.Lock()
		busy := !r.done
		r.mu.Unlock()
		// S-50: a run that no frontend watches (a closed tab, a stopped TUI) or that waits for an answer too long
		// ends at the next start.
		if busy && !r.abandoned(time.Now()) {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a join of this device is in progress"))
		}
		if busy {
			nj.a.log.Info("guided onboarding: an abandoned session ends", "same_user", r.uid == uid)
			r.cancel()
			select {
			case <-r.ended:
			case <-time.After(10 * time.Second):
				return nil, connect.NewError(connect.CodeAlreadyExists,
					errors.New("a join of this device is in progress (it ends now; try again)"))
			}
			if _, err := os.Stat(nj.a.path("agent.json")); err == nil {
				return nil, errJoined
			}
		}
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	rctx, cancel := context.WithCancel(context.Background())
	r := &onboardRun{id: hex.EncodeToString(b[:]), uid: uid, answers: make(chan answer, 1), changed: make(chan struct{}),
		cancel: cancel, ended: make(chan struct{}), watched: time.Now()}
	nj.run = r
	name := req.Msg.GetName()
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.Split(h, ".")[0])
	}
	o := onboard.Options{Input: req.Msg.GetInput(), Name: name, Browser: req.Msg.GetBrowser(),
		Fingerprint: req.Msg.GetFingerprint()}
	if len(o.Fingerprint) == 0 {
		o.Fingerprint = nil
	}
	env := nj.a.OnboardEnv(runtime.GOOS, nil, nil)
	nj.a.log.Info("guided onboarding started", "caller", ctx.Value(peerKey{}))
	go func() {
		defer close(r.ended)
		res, err := onboard.Run(rctx, r, env, o)
		r.mu.Lock()
		r.done, r.result, r.question = true, res, nil
		if err != nil {
			r.err = err.Error()
		}
		r.bump()
		r.mu.Unlock()
		cancel()
		if err == nil {
			nj.a.log.Info("guided onboarding: joined", "device", res.DeviceID, "state", res.State)
			nj.once.Do(func() { close(nj.joined) })
		} else {
			nj.a.log.Info("guided onboarding ended", "error", err)
		}
	}()
	return connect.NewResponse(&localv1.StartOnboardResponse{Session: r.id}), nil
}

// session returns the run of the session of the caller.
func (s *notJoinedService) session(ctx context.Context, id string) (*onboardRun, error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	uid, _ := ctx.Value(peerUIDKey{}).(uint32)
	s.nj.mu.Lock()
	r := s.nj.run
	s.nj.mu.Unlock()
	if r == nil || r.id != id {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no such join"))
	}
	if r.uid != uid {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("another user started this join"))
	}
	return r, nil
}

func (s *notJoinedService) WatchOnboard(ctx context.Context, req *connect.Request[localv1.WatchOnboardRequest]) (*connect.Response[localv1.WatchOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.watched = time.Now()
	if r.seq <= req.Msg.GetAfter() && !r.done {
		ch := r.changed
		r.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-ch:
		case <-time.After(watchWait):
		}
		r.mu.Lock()
	}
	defer r.mu.Unlock()
	r.watched = time.Now()
	out := &localv1.WatchOnboardResponse{Seq: r.seq, Question: r.question, Done: r.done, Error: r.err,
		DeviceId: r.result.DeviceID, Name: r.result.Name, State: r.result.State,
		VerificationCode: r.result.VerificationCode}
	for _, n := range r.notices {
		if n.GetSeq() > req.Msg.GetAfter() {
			out.Notices = append(out.Notices, n)
		}
	}
	return connect.NewResponse(out), nil
}

func (s *notJoinedService) AnswerOnboard(ctx context.Context, req *connect.Request[localv1.AnswerOnboardRequest]) (*connect.Response[localv1.AnswerOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	open := r.question != nil && r.question.GetId() == req.Msg.GetQuestion()
	r.mu.Unlock()
	if !open {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this question is not open"))
	}
	select {
	case r.answers <- answer{question: req.Msg.GetQuestion(), text: req.Msg.GetAnswer()}:
	default:
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("an answer is already waiting"))
	}
	return connect.NewResponse(&localv1.AnswerOnboardResponse{}), nil
}

func (s *notJoinedService) CancelOnboard(ctx context.Context, req *connect.Request[localv1.CancelOnboardRequest]) (*connect.Response[localv1.CancelOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	r.cancel()
	return connect.NewResponse(&localv1.CancelOnboardResponse{}), nil
}

// The onboarding calls of a device that joined.

func (l *localService) StartOnboard(context.Context, *connect.Request[localv1.StartOnboardRequest]) (*connect.Response[localv1.StartOnboardResponse], error) {
	return nil, errJoined
}

func (l *localService) WatchOnboard(context.Context, *connect.Request[localv1.WatchOnboardRequest]) (*connect.Response[localv1.WatchOnboardResponse], error) {
	return nil, errJoined
}

func (l *localService) AnswerOnboard(context.Context, *connect.Request[localv1.AnswerOnboardRequest]) (*connect.Response[localv1.AnswerOnboardResponse], error) {
	return nil, errJoined
}

func (l *localService) CancelOnboard(context.Context, *connect.Request[localv1.CancelOnboardRequest]) (*connect.Response[localv1.CancelOnboardResponse], error) {
	return nil, errJoined
}

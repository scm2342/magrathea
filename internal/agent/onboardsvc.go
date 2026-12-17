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
	"fmt"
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

// onboardRun is one guided onboarding of the socket: the session of the engine (internal/onboard) and the user who
// started it.
type onboardRun struct {
	id   string
	user string // the id of the local user (localUser)
	s    *onboard.Session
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
	u, _ := ctx.Value(peerUIDKey{}).(localUser)
	nj := s.nj
	if _, err := os.Stat(nj.a.path("agent.json")); err == nil {
		return nil, errJoined
	}
	nj.mu.Lock()
	defer nj.mu.Unlock()
	if r := nj.run; r != nil && !r.s.Done() {
		// S-50: a session that no frontend watches (a closed tab, a stopped TUI) or that waits for an answer too long
		// ends at the next start.
		if !r.s.Abandoned() {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a join of this device is in progress"))
		}
		nj.a.log.Info("guided onboarding: an abandoned session ends", "same_user", r.user == u.id)
		r.s.Cancel()
		select {
		case <-r.s.Ended():
		case <-time.After(10 * time.Second):
			return nil, connect.NewError(connect.CodeAlreadyExists,
				errors.New("a join of this device is in progress (it ends now; try again)"))
		}
		if _, err := os.Stat(nj.a.path("agent.json")); err == nil {
			return nil, errJoined
		}
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	name := req.Msg.GetName()
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.Split(h, ".")[0])
	}
	o := onboard.Options{Input: req.Msg.GetInput(), Name: name, Browser: req.Msg.GetBrowser(),
		Fingerprint: req.Msg.GetFingerprint(), Method: onboard.Method(req.Msg.GetMethod()), Idp: req.Msg.GetIdp(),
		Web: req.Msg.GetWeb(), Device: req.Msg.GetDevice(), AcceptDocuments: req.Msg.GetAcceptDocuments()}
	if o.Method != "" && o.Method != onboard.MethodOidc && o.Method != onboard.MethodRequest {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("no method %q", o.Method))
	}
	if req.Msg.ClaimName != nil {
		o.ClaimName = req.Msg.ClaimName
	}
	if req.Msg.ClaimEmail != nil {
		o.ClaimEmail = req.Msg.ClaimEmail
	}
	if len(o.Fingerprint) == 0 {
		o.Fingerprint = nil
	}
	owner := u.id
	nj.a.onboardOwner.Store(&owner) // S-52: the access request of this session belongs to this user
	nj.a.log.Info("guided onboarding started", "caller", ctx.Value(peerKey{}))
	r := &onboardRun{id: hex.EncodeToString(b[:]), user: u.id}
	r.s = onboard.Start(nj.a.OnboardEnv(runtime.GOOS, nil, nil), o, func(res onboard.Result, err error) {
		if err != nil {
			nj.a.log.Info("guided onboarding ended", "error", err)
			return
		}
		nj.a.log.Info("guided onboarding: joined", "device", res.DeviceID, "state", res.State)
		nj.once.Do(func() { close(nj.joined) })
	})
	nj.run = r
	return connect.NewResponse(&localv1.StartOnboardResponse{Session: r.id}), nil
}

// session returns the run of the session of the caller.
func (s *notJoinedService) session(ctx context.Context, id string) (*onboardRun, error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	u, _ := ctx.Value(peerUIDKey{}).(localUser)
	s.nj.mu.Lock()
	r := s.nj.run
	s.nj.mu.Unlock()
	if r == nil || r.id != id {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no such join"))
	}
	if r.user != u.id {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("another user started this join"))
	}
	return r, nil
}

func (s *notJoinedService) WatchOnboard(ctx context.Context, req *connect.Request[localv1.WatchOnboardRequest]) (*connect.Response[localv1.WatchOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	snap := r.s.Watch(ctx, req.Msg.GetAfter(), watchWait)
	out := &localv1.WatchOnboardResponse{Seq: snap.Seq, Done: snap.Done, Error: snap.Err, DeviceId: snap.Result.DeviceID,
		Name: snap.Result.Name, State: snap.Result.State, VerificationCode: snap.Result.VerificationCode}
	if q := snap.Question; q != nil {
		out.Question = &localv1.OnboardQuestion{Id: q.ID, Step: string(q.Step), Text: q.Text, Default: q.Default,
			Detail: q.Detail, Optional: q.Optional}
		for _, c := range q.Choices {
			out.Question.Choices = append(out.Question.Choices, &localv1.OnboardChoice{Value: c.Value, Label: c.Label})
		}
	}
	for _, n := range snap.Notices {
		out.Notices = append(out.Notices, &localv1.OnboardNotice{Seq: n.Seq, Step: string(n.Step), Text: n.Text, Url: n.URL,
			Code: n.Code})
	}
	return connect.NewResponse(out), nil
}

func (s *notJoinedService) AnswerOnboard(ctx context.Context, req *connect.Request[localv1.AnswerOnboardRequest]) (*connect.Response[localv1.AnswerOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	if err := r.s.Answer(req.Msg.GetQuestion(), req.Msg.GetAnswer()); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	return connect.NewResponse(&localv1.AnswerOnboardResponse{}), nil
}

func (s *notJoinedService) CancelOnboard(ctx context.Context, req *connect.Request[localv1.CancelOnboardRequest]) (*connect.Response[localv1.CancelOnboardResponse], error) {
	r, err := s.session(ctx, req.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	r.s.Cancel()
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

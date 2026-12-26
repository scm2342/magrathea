package agent

// The network access of this device (plan 68 §4.5, §4.6, ADR-0099): the confirmation limit from the renewal, the
// behaviour after a refusal by the limits, RenewNow after a login, and the mark of the client setting
// connection.end_session.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// refusalRetry: after a refusal by the limits the agent asks again at most once in this time (plan 68 §4.6, SEC-08),
// and at once after a login on the device (RenewNow).
const refusalRetry = 10 * time.Minute

// renewNowWindow: the agent takes at most one RenewNow in this time (S-548): each local user of an active session can
// call it, and each call asks a server node and uses the rate limit of the device there.
const renewNowWindow = 30 * time.Second

// accessMarkFile is the mark "network access ended by a disconnect" in the state directory (connection.end_session).
const accessMarkFile = "access-ended"

// refusedReason is the machine-readable reason of a refusal by the limits (plan 68 §4.5): the first word of the text
// of the server node. "": not a refusal by the limits.
func refusedReason(msg string) string {
	for _, r := range []struct{ prefix, reason string }{{"idle: ", "idle"}, {"confirmation due: ", "confirmation-due"},
		{"access-ending: ", "access-ending"}, {"access-ended: ", "access-ended"}} {
		if strings.HasPrefix(msg, r.prefix) {
			return r.reason
		}
	}
	return ""
}

// retryLater reports whether the last refusal by the limits is younger than refusalRetry: the agent does not ask
// again yet. A refusal time after now (the clock went back) counts as now (S-557): the agent asks again after
// refusalRetry, not when the clock passes the old time.
func (a *Agent) retryLater(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.RenewalRefused == "" || a.state.RefusedMs <= 0 {
		return false
	}
	if now.UnixMilli() < a.state.RefusedMs {
		a.state.RefusedMs = now.UnixMilli()
	}
	return now.Before(time.UnixMilli(a.state.RefusedMs).Add(refusalRetry))
}

// noteRenewTry keeps the time of the first renewal try without an answer of a server node since the last answer
// (S-556): only with it do the frontends say that no server node answers after the end of the network access.
func (a *Agent) noteRenewTry(err error, now time.Time) {
	switch connect.CodeOf(err) {
	case connect.CodeCanceled: // the agent stopped the step: not a try
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeUnknown:
		if err != nil {
			a.renewFailedMs.CompareAndSwap(0, now.UnixMilli())
			return
		}
		a.renewFailedMs.Store(0)
	default: // an answer: a certificate, a refusal, the rate limit
		a.renewFailedMs.Store(0)
	}
}

// shortLimit reports whether this is a user device with a confirmation limit of 24 hours or shorter (question 598),
// from the last renewal.
func (a *Agent) shortLimit() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	l := time.Duration(a.state.ConfirmLimitMs) * time.Millisecond
	return a.state.UserDevice && l > 0 && l <= statemodel.ShortLimit
}

// endSession is the effective value of connection.end_session (with the locks of the device grant, plan 47).
func (a *Agent) endSession() bool {
	return settings.String(a.effective(a.currentBundle(), a.loadOverrides())["connection.end_session"].Value) == "on"
}

type accessMark struct {
	SinceMs int64  `json:"since_ms"`
	By      string `json:"by"`
}

// accessEnded returns the time of the mark (0: none).
func (a *Agent) accessEnded() int64 {
	b, err := os.ReadFile(a.path(accessMarkFile))
	if err != nil {
		return 0
	}
	var m accessMark
	if json.Unmarshal(b, &m) != nil || m.SinceMs == 0 {
		return 1 // a damaged mark is a mark
	}
	return m.SinceMs
}

// accessMark returns the time of the mark when it applies (0: none, or it does not apply): only with
// connection.end_session and a short limit (S-550). A mark that does not apply has no effect, and renew removes it.
func (a *Agent) accessMark() int64 {
	if !a.shortLimit() || !a.endSession() {
		return 0
	}
	return a.accessEnded()
}

// markProbe: with the mark, the agent asks the server nodes for the current limit at most once in this time (a
// renewal without a certificate), so that a mark goes when the admin removes the short limit (S-550).
const markProbe = time.Hour

// endAccessAtDisconnect writes the mark at an explicit disconnect of the user, with connection.end_session and a
// short limit, and removes the operational certificate from the current generation: at the next connect Nebula has
// the bootstrap certificate (it reaches the server nodes and the login), and the agent asks for no operational
// certificate until a login on this device (RenewNow).
func (a *Agent) endAccessAtDisconnect(by string) {
	if !a.shortLimit() || !a.endSession() {
		return
	}
	b, _ := json.Marshal(accessMark{SinceMs: a.opt.Now().UnixMilli(), By: by})
	if err := generation.WriteFileAtomic(a.path(accessMarkFile), b, 0o640); err != nil {
		a.log.Warn("the mark of connection.end_session", "error", err)
		return
	}
	a.log.Info("the network access ended at the disconnect (connection.end_session): a login on this device starts it")
	cur := a.currentCerts()
	if bnd := a.currentBundle(); bnd != nil && len(cur.operational) > 0 {
		if _, err := a.writeGeneration(bnd, certs{bootstrap: cur.bootstrap}); err != nil {
			a.log.Warn("the generation without the operational certificate", "error", err)
		}
	}
}

// clearAccessMark removes the mark; true when there was one.
func (a *Agent) clearAccessMark() (bool, error) { return ClearAccessMark(a.opt.Dir) }

// ClearAccessMark removes the mark of connection.end_session in the state directory dir; true when there was one. The
// app of Android calls it after a login, also while the agent does not run (no socket).
func ClearAccessMark(dir string) (bool, error) {
	err := os.Remove(filepath.Join(dir, accessMarkFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RenewNow lets the loop renew at once, also after a refusal and for a certificate that is not due (plan 68 §4.6): a
// login on this device started or kept the network access. The app of Android calls it directly (no other user calls
// it, so no window).
func (a *Agent) RenewNow() { a.renewNow(true) }

// renewNow is RenewNow. Without always, the agent takes at most one call in renewNowWindow (S-548: the socket, where
// each local user of an active session can call it); false: the call had no effect. always: also inside the window
// (the Android core, or a login cleared the mark of connection.end_session).
func (a *Agent) renewNow(always bool) bool {
	now := a.opt.Now().UnixMilli()
	for {
		last := a.lastRenewNow.Load()
		// A clock that went back (now < last) does not stop the call.
		if !always && last != 0 && now >= last && now < last+renewNowWindow.Milliseconds() {
			return false
		}
		if a.lastRenewNow.CompareAndSwap(last, now) {
			break
		}
	}
	a.renewForce.Store(true)
	a.renewWoken.Store(true)
	// S-549: only the long-poll of the configuration ends, not the step: a running renewal, a key rotation and the
	// dead-man check of a new configuration complete (a check that fails still rolls back).
	if f := a.pollCancel.Load(); f != nil {
		(*f)()
	}
	a.wake()
	return true
}

// RenewNow is RenewNow for the frontends of the socket. It also clears the mark of connection.end_session (the
// same right as the switch, without polkit: the mark is not a control).
func (l *localService) RenewNow(ctx context.Context, _ *connect.Request[localv1.RenewNowRequest]) (*connect.Response[localv1.RenewNowResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	out := &localv1.RenewNowResponse{}
	if c, ok := ctx.Value(callerKey{}).(caller); ok && l.a.joiner(c) {
		if out.MarkCleared, err = l.a.clearAccessMark(); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}
	if !l.a.renewNow(out.MarkCleared) {
		l.a.log.Debug("RenewNow inside the window of the last one: no effect", "caller", p)
		return connect.NewResponse(out), nil
	}
	l.a.log.Info("renewal at once after a login (RenewNow)", "caller", p, "mark_cleared", out.MarkCleared)
	return connect.NewResponse(out), nil
}

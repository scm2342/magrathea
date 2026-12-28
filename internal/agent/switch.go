package agent

// The switch "connected / disconnected" of the user (ADR-0066, ADR-0070; plan 41 §2.1, §2.8). Disconnect stops
// Nebula and makes the agent silent: one last report "disconnected by the user", then no contact with the server
// nodes until the connect. The state stays in the file disconnected of the data directory (after a restart and a
// reboot; the unit of Nebula does not start while it exists). Connect: the renewal and the configuration (the
// agreement of a second node, ADR-0043) first, then the start of Nebula.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"google.golang.org/protobuf/proto"
)

// Switcher stops and starts Nebula of this device: the unit of the installation, the child process of `magrathea
// up`, or the VPN of Android. StopNebula returns when Nebula stopped.
type Switcher interface {
	StopNebula(ctx context.Context) error
	StartNebula(ctx context.Context) error
}

// disconnectedFile is the state of a disconnect by the user. The supervisor of the WireGuard bridges reads it too
// (wgbridge.DisconnectedFile): no bridge runs while it exists.
const disconnectedFile = wgbridge.DisconnectedFile

type disconnectState struct {
	SinceMs int64  `json:"since_ms"`
	By      string `json:"by"`
}

// disconnected returns the state of a disconnect (ok false: connected).
func (a *Agent) disconnected() (disconnectState, bool) {
	var st disconnectState
	b, err := os.ReadFile(a.path(disconnectedFile))
	if err != nil {
		return st, false
	}
	// S-87: a file that the agent can not read still stops the units of Nebula (their condition): it is a disconnect,
	// so that connect removes it.
	if json.Unmarshal(b, &st) != nil || st.SinceMs == 0 {
		st = disconnectState{By: "an unknown user (a damaged state file)"}
	}
	return st, true
}

// disconnectPermitted reports whether the setting connection.user_disconnect permits a disconnect. Its default is
// deny when the exit node is required or the kill switch is on (P-09), unless an admin set the key.
func (a *Agent) disconnectPermitted() bool {
	return permitsDisconnect(a.effective(a.currentBundle(), a.loadOverrides()))
}

// permitsDisconnect is the rule of disconnectPermitted on the effective settings.
func permitsDisconnect(eff map[string]settings.Effective) bool {
	e := eff["connection.user_disconnect"]
	if e.Source == "default" &&
		(eff["exit.mode"].Value == `"required"` || eff["exit.kill_switch"].Value == `"on"`) {
		return false
	}
	return e.Value != `"deny"`
}

// switchRight checks that the caller may switch: the user who joined the host, root, the user of the agent and the
// members of the socket group (the check of the call gave the action switch); another user needs switch-other.
func (a *Agent) switchRight(ctx context.Context, interactive bool) error {
	return a.joinerRight(ctx, interactive, actionSwitchOther)
}

// joinerRight is the rule of switchRight, forgetRight and the first credentials (S-71): root, the user of the agent,
// the members of the socket group and the user who joined the host; another caller needs the polkit action other.
func (a *Agent) joinerRight(ctx context.Context, interactive bool, other string) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if a.joiner(c) {
		return nil
	}
	return a.authorizeCall(ctx, other, interactive)
}

// joiner is the rule of joinerRight without polkit: root, the user of the agent, the members of the socket group and
// the user who joined the host.
func (a *Agent) joiner(c caller) bool {
	return a.privileged(c.localUser) || inGroup(c.localUser, a.opt.SocketGroup) || a.joinedBy(c.localUser)
}

// forUserRight checks a switch of root for the user with the login (S-132): only root may name a user, and the user
// needs the rule of the joiner (the user who joined, the user of the agent, the socket group; no polkit).
func (a *Agent) forUserRight(ctx context.Context, login string) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok || !c.admin {
		return errors.New("agent: only root (an administrator) switches for another user")
	}
	u, err := user.Lookup(login)
	if err != nil {
		return fmt.Errorf("agent: the user %q: %w", login, err)
	}
	lu, err := lookupUser(u)
	if err != nil {
		return fmt.Errorf("agent: the user %q: %w", login, err)
	}
	if !a.joiner(caller{localUser: lu}) {
		return fmt.Errorf("agent: the user %s may not switch this device (it needs the password of an admin: "+
			"magrathea connect or disconnect)", login)
	}
	return nil
}

// withSwitchRight sets the field switch_right of a status for the caller of ctx (ADR-0072): it may switch without
// switch-other. The hash of WatchStatus does not include it (it is the same for each call of one caller).
func (a *Agent) withSwitchRight(ctx context.Context, st *localv1.GetStatusResponse) *localv1.GetStatusResponse {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok || st == nil {
		return st
	}
	st = proto.Clone(st).(*localv1.GetStatusResponse)
	st.SwitchRight = a.joiner(c)
	return st
}

// SetConnected connects or disconnects this device.
func (l *localService) SetConnected(ctx context.Context, req *connect.Request[localv1.SetConnectedRequest]) (*connect.Response[localv1.SetConnectedResponse], error) {
	a := l.a
	name, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.switchRight(ctx, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	if u := req.Msg.GetForUser(); u != "" {
		// S-132 (SR-2026-12-05): root (the NetworkManager plugin) switches for the user of the profile; that user
		// must have the switch right without switch-other.
		if err := a.forUserRight(ctx, u); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		name = u
	}
	if a.opt.Switcher == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("agent: this mode has no switch"))
	}
	if req.Msg.GetConnected() {
		err = a.connectNebula()
	} else {
		// S-78: the stop and the last report do not end with the call (a closed tab, Ctrl-C): else Nebula can stay
		// stopped while the state says "connected". disconnectNebula has its own timeouts.
		err = a.disconnectNebula(context.WithoutCancel(ctx), name)
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.SetConnectedResponse{}), nil
}

// disconnectNebula stops Nebula, writes the state and sends the last report; then the loop is silent.
func (a *Agent) disconnectNebula(ctx context.Context, by string) error {
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if _, ok := a.disconnected(); ok {
		return nil
	}
	if !a.disconnectPermitted() {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("agent: this device is always on "+
			"(the setting connection.user_disconnect of the network, or a required exit node)"))
	}
	// The services of this device stop first (plan 61 §9; best effort: the supervisor stops their proxies anyway).
	_, _ = a.stopPublished(ctx)
	// The state first: the condition of the unit (and the path unit) then does not start Nebula again.
	st := disconnectState{SinceMs: a.opt.Now().UnixMilli(), By: by}
	b, _ := json.Marshal(st)
	if err := generation.WriteFileAtomic(a.path(disconnectedFile), b, 0o640); err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := a.opt.Switcher.StopNebula(sctx); err != nil {
		// The device stays connected (P-09: an error leaves it so).
		_ = os.Remove(a.path(disconnectedFile))
		_ = a.opt.Switcher.StartNebula(ctx)
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("agent: Nebula did not stop: %w", err))
	}
	a.log.Info("disconnected by the user: Nebula stopped, the agent does not contact the server nodes", "by", by)
	a.endAccessAtDisconnect(by) // plan 68 §4.6: connection.end_session
	// The last report, with the state (best effort: an unreachable node does not stop the disconnect).
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
	defer rcancel()
	if a.lastReportFn != nil {
		a.lastReportFn(rctx)
	} else {
		version := uint64(0)
		if bnd := a.currentBundle(); bnd != nil {
			version = bnd.GetConfigVersion()
		}
		a.report(rctx, a.newClient(), version, "")
	}
	a.silence()
	return nil
}

// Disconnect is the switch of an app without the agent socket (Android, plan 41 §2.1): the same checks, state and
// last report as the socket call. The app then stops its VPN.
func (a *Agent) Disconnect(ctx context.Context, by string) error {
	if a.opt.Switcher == nil {
		return errors.New("agent: this mode has no switch")
	}
	return a.disconnectNebula(ctx, by)
}

// ClearDisconnect ends a disconnect when the app starts Nebula itself (Android: the start renews first, then starts
// Nebula, as the connect of the loop).
func (a *Agent) ClearDisconnect() error {
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if err := os.Remove(a.path(disconnectedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// connectNebula ends the disconnect: the loop renews and gets the configuration, then starts Nebula.
func (a *Agent) connectNebula() error {
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if _, ok := a.disconnected(); !ok {
		return nil
	}
	if err := os.Remove(a.path(disconnectedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	a.startPending.Store(true)
	a.log.Info("connected by the user: the agent renews, then starts Nebula")
	a.wake()
	return nil
}

// silence stops a running step of the loop (a long-poll to a node): the disconnect is silent at once.
func (a *Agent) silence() {
	if f := a.stepCancel.Load(); f != nil {
		(*f)()
	}
	a.wake()
}

// wake lets the loop look at the state again.
func (a *Agent) wake() {
	select {
	case a.switchCh <- struct{}{}:
	default:
	}
}

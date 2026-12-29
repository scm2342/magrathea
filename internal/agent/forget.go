package agent

// "Forget network" (release 0.33, plan 41 §2.2, ADR-0066, ADR-0070 P-01, P-02, P-07, P-12). The user typed the name of
// the network. The agent signs a self-revocation (purpose "device-leave"; only here, never through Sign or
// SignRequestHeader) and sends it to a server node, which revokes the device. Then the agent stops Nebula, deletes
// its state (the keys, the generations, the state file, the sessions) and stops; systemd starts it again in the mode
// "not joined" (ADR-0065). When no node took the self-revocation, the answer has the reason and the signed text (an
// admin can send it later); only a second call with local_only deletes the state.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// forgottenFile is the marker of a "forget" (P-07): the declarative join (magrathea-agent-join) does not run again
// while it exists. A new join removes it.
const forgottenFile = "forgotten"

// LeaveStatementPrefix starts the text of a signed self-revocation (P-12).
const LeaveStatementPrefix = "MGL1:"

// keptAtForget reports whether a file of the data directory stays at a forget: the wrapping credentials of the host
// (ADR-0062: not of the network; the next join uses them) and the marker.
func keptAtForget(name string) bool {
	return strings.HasSuffix(name, ".cred") || name == ProtectionFile || name == forgottenFile
}

// LeaveStatement is the text of a signed self-revocation.
func LeaveStatement(s *signv1.Signed) (string, error) {
	b, err := proto.Marshal(s)
	if err != nil {
		return "", err
	}
	return LeaveStatementPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseLeaveStatement reads the text of LeaveStatement (spaces and line breaks are ignored).
func ParseLeaveStatement(text string) (*signv1.Signed, error) {
	text = strings.Join(strings.Fields(text), "")
	if !strings.HasPrefix(text, LeaveStatementPrefix) {
		return nil, fmt.Errorf("not a self-revocation (it starts with %s)", LeaveStatementPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, LeaveStatementPrefix))
	if err != nil || len(b) > 16<<10 {
		return nil, errors.New("the self-revocation text is damaged")
	}
	s := &signv1.Signed{}
	r := &signv1.DeviceSelfRevocation{}
	if proto.Unmarshal(b, s) != nil || proto.Unmarshal(s.GetBody(), r) != nil || r.GetDeviceId() == "" {
		return nil, errors.New("the self-revocation text is damaged")
	}
	return s, nil
}

// Forget is the socket call (the rights: forgetRight).
func (l *localService) Forget(ctx context.Context, req *connect.Request[localv1.ForgetRequest]) (*connect.Response[localv1.ForgetResponse], error) {
	a := l.a
	name, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.forgetRight(ctx, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	res, err := a.Forget(ctx, req.Msg.GetNetworkName(), req.Msg.GetLocalOnly(), name)
	if err != nil {
		return nil, err
	}
	if res.GetDeleted() {
		// The answer goes out first; then Run ends, and systemd starts the agent in the mode "not joined".
		time.AfterFunc(time.Second, func() {
			if f := a.runStop.Load(); f != nil {
				(*f)()
			}
		})
	}
	return connect.NewResponse(res), nil
}

// forgetRight checks that the caller may forget the network (P-02): the user who joined the host, root, the user of
// the agent and the members of the socket group (the check of the call gave the action forget, with the password of
// the user through polkit); another user needs forget-other (the password of an admin).
func (a *Agent) forgetRight(ctx context.Context, interactive bool) error {
	return a.joinerRight(ctx, interactive, actionForgetOther)
}

// Forget sends the self-revocation (unless localOnly) and, when a node took it or localOnly is set, deletes the
// state. The caller checked the right; osUser goes into the body (the audit log of the nodes).
func (a *Agent) Forget(ctx context.Context, network string, localOnly bool, osUser string) (*localv1.ForgetResponse, error) {
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if a.state == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("agent: this device has not joined a network"))
	}
	if a.opt.Switcher == nil { // S-79: the agent can not stop Nebula in this mode
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("agent: this mode can not stop Nebula "+
			"(no -nebula-unit, -nebula-pid or -nebula-supervised): stop Nebula and the agent, then delete the data directory"))
	}
	if strings.TrimSpace(network) != a.state.NetworkName {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("agent: the name does not match the network of this device (magrathea status shows it)"))
	}
	a.mu.RLock()
	netID := a.chain.Current().GetNetworkId()
	a.mu.RUnlock()
	signed, err := sign.SignMessage(sign.PurposeLeave, &signv1.DeviceSelfRevocation{Version: 1, NetworkId: netID,
		DeviceId: a.state.DeviceID, TimeMs: a.opt.Now().UnixMilli(), OsUser: osUser}, a.signer())
	if err != nil {
		return nil, err
	}
	statement, err := LeaveStatement(signed)
	if err != nil {
		return nil, err
	}
	res := &localv1.ForgetResponse{Statement: statement}
	if !localOnly {
		_, _ = a.stopPublished(ctx) // plan 61 §9: also when the self-revocation does not reach a node
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := a.newClient().leave(sctx, signed)
		cancel()
		if err != nil {
			a.log.Warn("forget: the self-revocation was not sent; the state stays", "error", err)
			res.Error = err.Error()
			return res, nil
		}
		res.Revoked = true
		a.log.Info("forget: the device left its network", "device", a.state.DeviceID, "by", osUser)
	}
	stay, err := a.deleteNetwork(ctx, res.GetRevoked())
	if err != nil {
		return nil, err
	}
	res.Deleted, res.HostRulesStay = true, stay
	if a.opt.JoinFile != "" {
		if _, err := os.Stat(a.opt.JoinFile); err == nil {
			res.JoinFile = a.opt.JoinFile
		}
	}
	a.log.Warn("forget: the state of the network is deleted; the agent starts again in the mode \"not joined\"",
		"revoked", res.Revoked, "by", osUser)
	return res, nil
}

// deleteNetwork stops the loop and Nebula, writes the marker and deletes the files of the network. revoked: a node
// took the self-revocation; then a failed stop of Nebula does not keep the state (S-77: the device is revoked, and
// its certificates are on the blocklist); else the state stays when Nebula does not stop. stay: the rules of the host
// stay, because no keeper removed them (S-283).
func (a *Agent) deleteNetwork(ctx context.Context, revoked bool) (stay bool, err error) {
	a.forgetting.Store(true)
	a.silence()
	// S-79: the marker first: an interrupted forget completes at the next start of the agent (completeForget).
	if err := generation.WriteFileAtomic(a.path(forgottenFile),
		[]byte(strconv.FormatInt(a.opt.Now().UnixMilli(), 10)+"\n"), 0o640); err != nil {
		a.forgetting.Store(false)
		return false, err
	}
	if sw := a.opt.Switcher; sw != nil {
		var restore func()
		restore, stay = a.releaseHost(ctx)
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err := sw.StopNebula(sctx)
		cancel()
		switch {
		case err != nil && !revoked:
			restore()
			_ = os.Remove(a.path(forgottenFile))
			a.forgetting.Store(false)
			a.wake()
			return false, connect.NewError(connect.CodeUnavailable, fmt.Errorf("agent: Nebula did not stop: %w", err))
		case err != nil:
			a.log.Warn("forget: Nebula did not stop; the state is deleted anyway (the device is revoked)", "error", err)
		}
	}
	// Plan 75: the capture stops, and its files go with the state; the open writer can start again later.
	if c := a.capture.Load(); c != nil {
		if err := c.Delete(); err != nil {
			a.log.Warn("forget: the local diagnostic capture", "error", err)
		}
		if f := a.opt.CaptureChanged; f != nil {
			f(false)
		}
	}
	if err := a.removeNetworkFiles(); err != nil {
		return stay, err
	}
	// The systemd installation: the path unit of Nebula waits again for the configuration of a new join.
	if w, ok := a.opt.Switcher.(interface{ StartWatch(context.Context) error }); ok {
		if err := w.StartWatch(context.WithoutCancel(ctx)); err != nil {
			a.log.Warn("forget: the path unit of Nebula did not start", "error", err)
		}
	}
	return stay, nil
}

// releaseWait is the longest wait for the keeper of magrathea nebula after the routing file goes (it steps each 10 s).
var releaseWait = 15 * time.Second

// releaseHost removes the routing file of the current generation and waits until the keeper of magrathea nebula
// removed its status file: then it removed the kill switch, the rules of the full tunnel and the forwarding of
// Magrathea (S-264, SR-2026-12-12; else they stay after Nebula stops, until a reboot). It returns the function that
// writes the routing file back (the forget did not complete), and stay: no keeper confirmed the removal (S-283, the
// frontends tell the user).
func (a *Agent) releaseHost(ctx context.Context) (restore func(), stay bool) {
	path := a.path("current", gateway.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		return func() {}, false
	}
	if err := os.Remove(path); err != nil {
		a.log.Warn("forget: the routing file not removed; the rules of the host can stay", "error", err)
		return func() {}, true
	}
	restore = func() {
		if err := generation.WriteFileAtomic(path, raw, 0o644); err != nil {
			a.log.Warn("forget: the routing file not written back", "error", err)
		}
	}
	status := filepath.Join(a.opt.NebulaRunDir, gateway.StatusFile)
	deadline := time.Now().Add(releaseWait)
	for {
		if _, err := os.Stat(status); errors.Is(err, os.ErrNotExist) {
			return restore, false
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			a.log.Warn("forget: magrathea nebula did not confirm the removal of the rules of the host (the kill switch, " +
				"the full tunnel); root runs magrathea gateway release, or a reboot removes them")
			return restore, true
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// removeNetworkFiles deletes the files of the data directory but the wrapping credentials and the marker.
func (a *Agent) removeNetworkFiles() error {
	entries, err := os.ReadDir(a.opt.Dir)
	if err != nil {
		return err
	}
	errs := []error{a.removeIdentityChain()}
	for _, e := range entries {
		if !keptAtForget(e.Name()) {
			errs = append(errs, os.RemoveAll(a.path(e.Name())))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("agent: the deletion of the state: %w", err)
	}
	return nil
}

// completeForget completes a forget that stopped (S-79): the marker and a state at the start of the agent. A new join
// removes the marker, so a state with the marker is the rest of an interrupted forget.
func (a *Agent) completeForget() error {
	if _, err := os.Stat(a.path(forgottenFile)); err != nil {
		return nil
	}
	if _, err := os.Stat(a.path("agent.json")); err != nil {
		return nil
	}
	a.log.Warn("forget: an interrupted forget; the state of the network is deleted now")
	return a.removeNetworkFiles()
}

// leave sends the self-revocation to the server nodes, one after the other, until one answers.
func (c *client) leave(ctx context.Context, signed *signv1.Signed) error {
	err := errors.New("no address of a server node")
	for _, t := range c.a.targets() {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err = apiv1connect.NewEnrollServiceClient(c.http(t), t.base).LeaveNetwork(cctx,
			connect.NewRequest(&apiv1.LeaveNetworkRequest{Revocation: signed}))
		cancel()
		if !retryable(ctx, err) {
			return err
		}
	}
	return err
}

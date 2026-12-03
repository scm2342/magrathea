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
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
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
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if c.uid == 0 || int(c.uid) == a.ownUID || inGroup(c.uid, a.opt.SocketGroup) {
		return nil
	}
	if a.state != nil && a.state.JoinedBy != "" && a.state.JoinedBy == strconv.FormatUint(uint64(c.uid), 10) {
		return nil
	}
	return a.authorize(ctx, actionForgetOther, interactive)
}

// Forget sends the self-revocation (unless localOnly) and, when a node took it or localOnly is set, deletes the
// state. The caller checked the right; osUser goes into the body (the audit log of the nodes).
func (a *Agent) Forget(ctx context.Context, network string, localOnly bool, osUser string) (*localv1.ForgetResponse, error) {
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	if a.state == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("agent: this device has not joined a network"))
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
	if err := a.deleteNetwork(ctx); err != nil {
		return nil, err
	}
	res.Deleted = true
	if a.opt.JoinFile != "" {
		if _, err := os.Stat(a.opt.JoinFile); err == nil {
			res.JoinFile = a.opt.JoinFile
		}
	}
	a.log.Warn("forget: the state of the network is deleted; the agent starts again in the mode \"not joined\"",
		"revoked", res.Revoked, "by", osUser)
	return res, nil
}

// deleteNetwork stops the loop and Nebula, writes the marker and deletes the files of the network.
func (a *Agent) deleteNetwork(ctx context.Context) error {
	a.forgetting.Store(true)
	a.silence()
	if sw := a.opt.Switcher; sw != nil {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := sw.StopNebula(sctx)
		cancel()
		if err != nil {
			a.forgetting.Store(false)
			a.wake()
			return connect.NewError(connect.CodeUnavailable, fmt.Errorf("agent: Nebula did not stop: %w", err))
		}
	}
	if err := generation.WriteFileAtomic(a.path(forgottenFile),
		[]byte(strconv.FormatInt(a.opt.Now().UnixMilli(), 10)+"\n"), 0o640); err != nil {
		return err
	}
	entries, err := os.ReadDir(a.opt.Dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !keptAtForget(e.Name()) {
			errs = append(errs, os.RemoveAll(a.path(e.Name())))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("agent: the deletion of the state: %w", err)
	}
	// The systemd installation: the path unit of Nebula waits again for the configuration of a new join.
	if w, ok := a.opt.Switcher.(interface{ StartWatch(context.Context) error }); ok {
		if err := w.StartWatch(ctx); err != nil {
			a.log.Warn("forget: the path unit of Nebula did not start", "error", err)
		}
	}
	return nil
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

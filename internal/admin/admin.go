// Package admin is the client side of the administration in the CLI (Phase 1): it makes change sets, signs them
// with the device signing key, approves them (self-approval, plans/05) and submits them. The FSM checks the
// signatures and the roles (plans/15, plans/16).
package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/scm2342/magrathea/internal/joindesc"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Client acts for the user of this device.
type Client struct {
	dev       Device
	deviceID  string
	networkID string
	userID    string
	// proposerID: the client of a proposer token (plan 43 §6); "": a user.
	proposerID string
	OSUser     string         // operating-system user of this frontend (plans/13)
	Session    *signv1.Signed // the session, after Login (or loaded by the caller)
	// Confirmation is the result of the confirmation of this device by the last login (plan 68 §4.3; nil: none, for
	// example a node before release 0.55 or a device without a confirmation limit). ConfirmationText has its text.
	Confirmation *apiv1.DeviceConfirmation
	// SessionFile is the file of the session of this OS user ("" none): Forget deletes it (S-76).
	SessionFile string
	Now         func() time.Time
	// Confirm, if set, gets the review of each change set before the signature (plans/19: effects, risk class).
	// An error stops the change set.
	Confirm func(*apiv1.Effects) error
	// ChangeStepUp, if set, gives the password and the TOTP code for the step-up of one change set
	// (auth.step_up.each_change, question 141). Without it, the client refuses a change set under the setting.
	ChangeStepUp func(ctx context.Context) (password, code string, err error)
}

// stepUpForChange makes the step-up for the change set (its hash) when the network has auth.step_up.each_change
// (question 141), or the approval requirements of its class need it (the requirement of the review, plan 50, S-171;
// author: the caller is the author of the change set).
// The passkey of an approval is enough too (assertion).
func (c *Client) stepUpForChange(ctx context.Context, hash []byte, assertion bool, e *apiv1.Effects, author bool) error {
	if assertion {
		return nil
	}
	if c.Session != nil { // a step-up for this change set already (for example the approval of an MCP proposal)
		s := &signv1.Session{}
		if proto.Unmarshal(c.Session.GetBody(), s) == nil && bytes.Equal(s.GetStepUpChangeSet(), hash) &&
			time.UnixMilli(s.GetStepUpUntilMs()).After(c.Now().Add(30*time.Second)) {
			return nil
		}
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return err
	}
	if !NeedsStepUpForChange(e, author, who.GetStepUpEachChange()) {
		return nil
	}
	if c.ChangeStepUp == nil {
		return errors.New("admin: this change set needs a step-up for it (auth.step_up.each_change or the approval " +
			"requirements)")
	}
	password, code, err := c.ChangeStepUp(ctx)
	if err != nil {
		return err
	}
	return c.StepUpFor(ctx, hash, password, code)
}

// LocalStatus returns the status of this device from the agent (plans/20). It needs no session.
func (c *Client) LocalStatus(ctx context.Context) (*localv1.GetStatusResponse, error) {
	return c.dev.Status(ctx)
}

// SetExit selects the exit node of this device (plans/24): a name, off, or default.
func (c *Client) SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error) {
	return c.dev.SetExit(ctx, selection)
}

// CloseTunnel closes a tunnel of this device, or all but the ones to the server nodes (release 0.28, plan 36): the
// next packet builds it again.
func (c *Client) CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error) {
	return c.dev.CloseTunnel(ctx, peer, all)
}

// Forget is "Forget network" of this device (release 0.33, plan 41 §2.2).
func (c *Client) Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error) {
	res, err := c.dev.Forget(ctx, network, localOnly)
	if err == nil && res.GetDeleted() {
		// S-76 (SR-2026-12-03): the session of this user belongs to the deleted device: drop it and its file.
		c.Session = nil
		if c.SessionFile != "" {
			_ = os.Remove(c.SessionFile)
		}
	}
	return res, err
}

// SendLeave sends the signed self-revocation of a device (the text of `magrathea forget` that no node took, P-12)
// to a server node. It needs no session: the signature of the device is the proof. alreadyRevoked: nothing changed.
func (c *Client) SendLeave(ctx context.Context, text string) (alreadyRevoked bool, err error) {
	signed, err := agent.ParseLeaveStatement(text)
	if err != nil {
		return false, err
	}
	err = c.call(ctx, func(h *http.Client, base string) error {
		resp, err := apiv1connect.NewEnrollServiceClient(h, base, serverOpts).LeaveNetwork(ctx,
			connect.NewRequest(&apiv1.LeaveNetworkRequest{Revocation: signed}))
		if err == nil {
			alreadyRevoked = resp.Msg.GetAlreadyRevoked()
		}
		return err
	})
	return alreadyRevoked, err
}

// SetConnected connects or disconnects this device (release 0.33, ADR-0066).
func (c *Client) SetConnected(ctx context.Context, connected bool) error {
	return c.dev.SetConnected(ctx, connected)
}

// renewDevice is a device that can renew at once (the agent socket; plan 68 §4.6).
type renewDevice interface {
	RenewNow(ctx context.Context) (bool, error)
}

// RenewNow lets the agent renew at once after a login on this device (plan 68 §4.6); cleared: the agent removed the
// mark of connection.end_session.
func (c *Client) RenewNow(ctx context.Context) (cleared bool, err error) {
	d, ok := c.dev.(renewDevice)
	if !ok {
		return false, errors.New("this device can not renew at once")
	}
	return d.RenewNow(ctx)
}

// LocalDebug returns the debug session of this device and the queries (release 0.17).
func (c *Client) LocalDebug(ctx context.Context) (*localv1.GetDebugResponse, error) {
	return c.dev.Debug(ctx)
}

// SetLocalDebug turns the debug session of this device on or off, or changes the permanent MCP consent. Off through
// the agent socket is EndDebug (release 0.40: the action use; it also ends the session of an admin).
func (c *Client) SetLocalDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	if g, ok := c.dev.(grantDevice); ok && !req.GetOn() && req.GetMcpAlways() == "" && req.GetService() == "" {
		return g.EndDebug(ctx)
	}
	return c.dev.SetDebug(ctx, req)
}

// captureDevice is the agent socket with the local diagnostic capture (plan 75). The Android core has its own screen.
type captureDevice interface {
	Capture(ctx context.Context) (*localv1.CaptureStatus, error)
	StartCapture(ctx context.Context, d time.Duration) (*localv1.CaptureStatus, error)
	StopCapture(ctx context.Context) (*localv1.CaptureStatus, error)
	DeleteCapture(ctx context.Context) error
	ExportCapture(ctx context.Context, w io.Writer) (int64, error)
}

// errNoCaptureHere: the device of this client has no local diagnostic capture through this frontend.
var errNoCaptureHere = errors.New("this device has no local diagnostic capture in this frontend")

func (c *Client) captureDev() (captureDevice, error) {
	if d, ok := c.dev.(captureDevice); ok {
		return d, nil
	}
	return nil, errNoCaptureHere
}

// LocalCapture is the state of the local diagnostic capture of this device (plan 75).
func (c *Client) LocalCapture(ctx context.Context) (*localv1.CaptureStatus, error) {
	d, err := c.captureDev()
	if err != nil {
		return nil, err
	}
	return d.Capture(ctx)
}

// StartLocalCapture starts the local diagnostic capture for d (0: the default).
func (c *Client) StartLocalCapture(ctx context.Context, dur time.Duration) (*localv1.CaptureStatus, error) {
	d, err := c.captureDev()
	if err != nil {
		return nil, err
	}
	return d.StartCapture(ctx, dur)
}

// StopLocalCapture stops the local diagnostic capture.
func (c *Client) StopLocalCapture(ctx context.Context) (*localv1.CaptureStatus, error) {
	d, err := c.captureDev()
	if err != nil {
		return nil, err
	}
	return d.StopCapture(ctx)
}

// DeleteLocalCapture deletes the capture file.
func (c *Client) DeleteLocalCapture(ctx context.Context) error {
	d, err := c.captureDev()
	if err != nil {
		return err
	}
	return d.DeleteCapture(ctx)
}

// ExportLocalCapture writes the capture file to w.
func (c *Client) ExportLocalCapture(ctx context.Context, w io.Writer) (int64, error) {
	d, err := c.captureDev()
	if err != nil {
		return 0, err
	}
	return d.ExportCapture(ctx, w)
}

// grantDevice is the agent socket with the debug grant (release 0.40, plan 47 §6.1).
type grantDevice interface {
	ListGrants(ctx context.Context) ([]*localv1.LocalGrant, error)
	SetGrant(ctx context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error)
	EndDebug(ctx context.Context) (*localv1.GetDebugResponse, error)
}

// settingsDevice is the part of the agent socket for the client settings of this device (plan 55 §6).
type settingsDevice interface {
	Settings(ctx context.Context) (*localv1.GetSettingsResponse, error)
	SetOverride(ctx context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error)
	SetAdvanced(ctx context.Context, on, confirmed bool) (*localv1.GetSettingsResponse, error)
}

// errNoSettings: the settings of this device need the agent socket.
var errNoSettings = errors.New("admin: the settings of this device need the agent socket (magrathea settings)")

// LocalSettings returns the client settings of this device with the rules and the own values (magrathea settings).
func (c *Client) LocalSettings(ctx context.Context) (*localv1.GetSettingsResponse, error) {
	d, ok := c.dev.(settingsDevice)
	if !ok {
		return nil, errNoSettings
	}
	return d.Settings(ctx)
}

// SetLocalOverride sets the own value of a setting (value JSON), removes it (empty value), or removes all own values.
func (c *Client) SetLocalOverride(ctx context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error) {
	d, ok := c.dev.(settingsDevice)
	if !ok {
		return nil, errNoSettings
	}
	return d.SetOverride(ctx, key, value, all)
}

// SetLocalAdvanced turns the advanced mode of this device on (after the warning) or off.
func (c *Client) SetLocalAdvanced(ctx context.Context, on bool) (*localv1.GetSettingsResponse, error) {
	d, ok := c.dev.(settingsDevice)
	if !ok {
		return nil, errNoSettings
	}
	return d.SetAdvanced(ctx, on, on)
}

// sentDevice is the agent socket with the reports that the device sent (release 0.53).
type sentDevice interface {
	SentReports(ctx context.Context) ([]*localv1.SentReport, error)
}

// LocalSentReports returns the reports that this device sent in the last 24 hours (plan 65 §7).
func (c *Client) LocalSentReports(ctx context.Context) ([]*localv1.SentReport, error) {
	d, ok := c.dev.(sentDevice)
	if !ok {
		return nil, errors.New("admin: the reports of this device need the agent socket (magrathea reports sent)")
	}
	return d.SentReports(ctx)
}

// errNoGrant: the debug grant needs the agent socket.
var errNoGrant = errors.New("admin: the debug grant needs the agent socket (magrathea debug grant)")

// LocalGrants returns the debug grants of this device, checked by the agent (release 0.40).
func (c *Client) LocalGrants(ctx context.Context) ([]*localv1.LocalGrant, error) {
	g, ok := c.dev.(grantDevice)
	if !ok {
		return nil, errNoGrant
	}
	return g.ListGrants(ctx)
}

// SetLocalGrant accepts the version with the hash of a debug grant, or withdraws it (release 0.40).
func (c *Client) SetLocalGrant(ctx context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error) {
	g, ok := c.dev.(grantDevice)
	if !ok {
		return nil, errNoGrant
	}
	return g.SetGrant(ctx, id, hash, accept)
}

// serviceDevice is a device with the agent socket: the services of the device (plan 61 §8).
type serviceDevice interface {
	Local() localv1connect.LocalAgentServiceClient
}

// errNoServices: the services of a device need the agent socket (not the Android app).
var errNoServices = errors.New("admin: this device can not publish services")

// LocalServices returns the services of this device, the services that it published and the pre-approval.
func (c *Client) LocalServices(ctx context.Context) (*localv1.ListServicesResponse, error) {
	d, ok := c.dev.(serviceDevice)
	if !ok {
		return nil, errNoServices
	}
	resp, err := d.Local().ListServices(ctx, connect.NewRequest(&localv1.ListServicesRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// LocalServiceCall sends a request of the services of this device (plan 61 §8): publish, stop, start, remove, the
// backend of a port, the pre-approval, or stop all. It returns the answer of the agent.
func (c *Client) LocalServiceCall(ctx context.Context, req proto.Message) (proto.Message, error) {
	d, ok := c.dev.(serviceDevice)
	if !ok {
		return nil, errNoServices
	}
	l := d.Local()
	switch m := req.(type) {
	case *localv1.PublishServiceRequest:
		return msg(l.PublishService(ctx, connect.NewRequest(m)))
	case *localv1.StopServiceRequest:
		return msg(l.StopService(ctx, connect.NewRequest(m)))
	case *localv1.StartServiceRequest:
		return msg(l.StartService(ctx, connect.NewRequest(m)))
	case *localv1.RemoveServiceRequest:
		return msg(l.RemoveService(ctx, connect.NewRequest(m)))
	case *localv1.SetServiceBackendRequest:
		return msg(l.SetServiceBackend(ctx, connect.NewRequest(m)))
	case *localv1.SetServiceAllowRequest:
		return msg(l.SetServiceAllow(ctx, connect.NewRequest(m)))
	case *localv1.StopAllServicesRequest:
		return msg(l.StopAllServices(ctx, connect.NewRequest(m)))
	}
	return nil, fmt.Errorf("admin: no service call %T", req)
}

// msg is the message of a Connect answer.
func msg[T any](resp *connect.Response[T], err error) (proto.Message, error) {
	if err != nil {
		return nil, err
	}
	m, _ := any(resp.Msg).(proto.Message)
	return m, nil
}

// New returns a client that acts through the device.
func New(ctx context.Context, dev Device) (*Client, error) {
	id, net, osUser, err := dev.Identity(ctx)
	if err != nil {
		return nil, err
	}
	return &Client{dev: dev, deviceID: id, networkID: net, OSUser: osUser, Now: time.Now}, nil
}

func (c *Client) call(ctx context.Context, fn func(h *http.Client, base string) error) error {
	header := ""
	if c.Session != nil {
		var err error
		if header, err = apiclient.EncodeSession(c.Session); err != nil {
			return err
		}
	}
	return c.dev.Call(ctx, header, fn)
}

// ErrOlderServer: the server node does not know a call of this frontend (bug report of 2026-11-30): it has an older
// release. errors.Is(err, ErrOlderServer) is true for an *OlderServerError.
var ErrOlderServer = errors.New("the server nodes are older than this frontend: upgrade the server nodes first")

// OlderServerError is ErrOlderServer for one call.
type OlderServerError struct{ Procedure string }

func (e *OlderServerError) Error() string {
	return fmt.Sprintf("%v (%s)", ErrOlderServer, path.Base(e.Procedure))
}

func (e *OlderServerError) Is(target error) bool { return target == ErrOlderServer }

// olderServer turns the answer HTTP 404 of a server node (Connect: unimplemented without a message of the node) into
// an *OlderServerError. A node that has the call and refuses a part of it gives its own message.
func olderServer(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		resp, err := next(ctx, req)
		var ce *connect.Error
		if errors.As(err, &ce) && ce.Code() == connect.CodeUnimplemented && strings.Contains(ce.Message(), "404") {
			return nil, &OlderServerError{Procedure: req.Spec().Procedure}
		}
		return resp, err
	}
}

// serverOpts are the options of the clients of the server nodes.
var serverOpts = connect.WithInterceptors(connect.UnaryInterceptorFunc(olderServer))

// Admin calls the AdminService.
func (c *Client) Admin(ctx context.Context, fn func(apiv1connect.AdminServiceClient) error) error {
	return c.call(ctx, func(h *http.Client, base string) error {
		return fn(apiv1connect.NewAdminServiceClient(h, base, serverOpts))
	})
}

func (c *Client) change(ctx context.Context, fn func(apiv1connect.ChangeServiceClient) error) error {
	return c.call(ctx, func(h *http.Client, base string) error {
		return fn(apiv1connect.NewChangeServiceClient(h, base, serverOpts))
	})
}

// Auth calls the AuthService.
func (c *Client) Auth(ctx context.Context, fn func(apiv1connect.AuthServiceClient) error) error {
	return c.call(ctx, func(h *http.Client, base string) error {
		return fn(apiv1connect.NewAuthServiceClient(h, base, serverOpts))
	})
}

// User returns the user ID of the session (or, without a session, of the owner of this device).
func (c *Client) User(ctx context.Context) (string, error) {
	if c.userID != "" {
		return c.userID, nil
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return "", err
	}
	if who.GetUserId() != "" {
		c.userID = who.GetUserId()
		return c.userID, nil
	}
	return "", errors.New("admin: the owner of this device is not a user")
}

// NewID makes an ID for a new object.
func (c *Client) NewID(prefix string) (string, error) { return ids.New(prefix, c.Now()) }

// Submit makes a change set with the operations on the current revision, signs and approves it, and submits it.
// It returns the new revision. Before the signature, Confirm (if set) gets the review.
func (c *Client) Submit(ctx context.Context, ops ...*raftv1.Operation) (uint64, error) {
	p, err := c.Prepare(ctx, ops...)
	if err != nil {
		return 0, err
	}
	if c.Confirm != nil {
		if err := c.Confirm(p.Effects); err != nil {
			return 0, err
		}
	}
	if policy, err := c.passkeyPolicy(ctx, p.Effects); err != nil {
		return 0, err
	} else if policy != "" {
		// The policy needs a passkey in the approval, and this client has none (the CLI, no cgo): the change set waits
		// as proposed, and the author approves it in the web GUI (a report of the owner, 2026-12-02: the CLI was
		// refused, and nothing waited for the GUI).
		id, err := p.Propose(ctx, "")
		if err != nil {
			return 0, err
		}
		return 0, &PasskeyProposedError{ID: id, Policy: policy}
	}
	return p.Submit(ctx)
}

// passkeyPolicy returns why the approval of the author needs a passkey in it ("": it does not): the requirement of
// the node (plan 50, S-171), or with an older node the policy auth.step_up.critical (F21, question 150).
func (c *Client) passkeyPolicy(ctx context.Context, e *apiv1.Effects) (string, error) {
	if e.GetRequirement() == nil && e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_HIGH {
		return "", nil
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return "", err
	}
	if !NeedsPasskey(e, true, who.GetStepUpCritical()) {
		return "", nil
	}
	if p := who.GetStepUpCritical(); p == "webauthn" || p == "webauthn-high" {
		return p, nil // the policy auth.step_up.critical (also a part of the table)
	}
	return "the approval requirements", nil
}

// StepUpOf is the step-up that the author (author true) or an approver needs for a change set with the effects e: the
// requirement of the node (plan 50, S-171); "" when an older node did not send it.
func StepUpOf(e *apiv1.Effects, author bool) string {
	q := e.GetRequirement()
	if q == nil {
		return ""
	}
	if author {
		return q.GetStepUp()
	}
	return q.GetApproverStepUp()
}

// NeedsPasskey reports whether the approval of the author (or of an approver) needs a passkey in it: from the
// requirement of the node, else (an older node) from the policy auth.step_up.critical of WhoAmI.
func NeedsPasskey(e *apiv1.Effects, author bool, policy string) bool {
	if e.GetRequirement() != nil {
		return StepUpOf(e, author) == "passkey"
	}
	risk := e.GetRiskClass()
	return (policy == "webauthn" && risk >= apiv1.RiskClass_RISK_CLASS_CRITICAL) ||
		(policy == "webauthn-high" && risk >= apiv1.RiskClass_RISK_CLASS_HIGH)
}

// NeedsStepUpForChange reports whether the approval needs a step-up for this change set (the password and the TOTP
// code): the requirement each-change, else (an older node) auth.step_up.each_change. For the requirement passkey,
// the passkey assertion in the approval is the step-up (NeedsPasskey).
func NeedsStepUpForChange(e *apiv1.Effects, author bool, each bool) bool {
	if e.GetRequirement() != nil {
		return StepUpOf(e, author) == "each-change"
	}
	return each
}

// NeedsStepUp reports whether the approval needs a step-up (a login in the last 10 minutes or more).
func NeedsStepUp(e *apiv1.Effects, author bool) bool {
	if e.GetRequirement() != nil {
		return StepUpOf(e, author) != "none" && StepUpOf(e, author) != ""
	}
	return e.GetRiskClass() >= apiv1.RiskClass_RISK_CLASS_MEDIUM
}

// PasskeyProposedError: the change set waits as proposed for the approval of its author with a passkey (in the web
// GUI). Policy: webauthn or webauthn-high (auth.step_up.critical), or "the approval requirements" (a passkey of the
// table that the policy does not say).
type PasskeyProposedError struct{ ID, Policy string }

func (e *PasskeyProposedError) Error() string {
	why := e.Policy
	if why == "webauthn" || why == "webauthn-high" {
		why = "auth.step_up.critical " + why
	}
	return "change set " + e.ID + " is proposed: its approval needs a passkey (" + why +
		"): approve it in magrathea gui (page Changes)"
}

// Prepared is a change set before the signature: the operations with the review of the node (plans/19).
type Prepared struct {
	c       *Client
	ops     []*raftv1.Operation
	Effects *apiv1.Effects
	Base    uint64 // the base revision of the review
}

// Prepare asks the node for the review of the operations at the current revision (PreviewChangeSet).
func (c *Client) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*Prepared, error) {
	var prev *connect.Response[apiv1.PreviewChangeSetResponse]
	if err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		prev, err = s.PreviewChangeSet(ctx, connect.NewRequest(&apiv1.PreviewChangeSetRequest{Operations: ops}))
		return err
	}); err != nil {
		return nil, err
	}
	return &Prepared{c: c, ops: ops, Effects: prev.Msg.GetEffects(), Base: prev.Msg.GetBaseRevision()}, nil
}

// Propose signs the change set without an approval and submits it (plans/22, question 91): it waits as proposed
// until its author approves it in the CLI or the TUI. origin says where it comes from (for example "mcp: <client
// name>"). It returns the ID of the change set.
func (p *Prepared) Propose(ctx context.Context, origin string) (string, error) {
	c := p.c
	user, err := c.User(ctx)
	if err != nil {
		return "", err
	}
	now := c.Now()
	id, err := c.NewID(ids.ChangeSet)
	if err != nil {
		return "", err
	}
	cs, err := c.dev.Sign(ctx, sign.PurposeChangeSet, &raftv1.ChangeSet{Version: 1, Id: id, NetworkId: c.networkID,
		BaseRevision: p.Base, Operations: p.ops, AuthorUserId: user, CreatedMs: now.UnixMilli(),
		ExpiresMs: now.Add(ProposalLifetime).UnixMilli(), Origin: origin}, c.Session)
	if err != nil {
		return "", err
	}
	var resp *connect.Response[apiv1.SubmitChangeSetResponse]
	if err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.SubmitChangeSet(ctx, connect.NewRequest(&apiv1.SubmitChangeSetRequest{ChangeSet: cs}))
		return err
	}); err != nil {
		return "", fmt.Errorf("admin: change set: %w", err)
	}
	if resp.Msg.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		return "", fmt.Errorf("admin: change set %s is %v, not proposed", id, resp.Msg.GetState())
	}
	return id, nil
}

// Submit signs the change set and its approval with the effects of the review, and submits it. The session of the
// client at this time is the step-up proof. A change set that needs more approvals returns *ProposedError.
func (p *Prepared) Submit(ctx context.Context) (uint64, error) {
	q, err := p.Begin(ctx)
	if err != nil {
		return 0, err
	}
	return q.Submit(ctx, nil)
}

// PreparedSubmit is a signed change set with the approval of its author before the signature of the approval:
// Challenge is the WebAuthn challenge of a passkey in the approval (F21 of the security review: the policy
// webauthn).
type PreparedSubmit struct {
	c         *Client
	second    bool   // the owner rule of the review (S-158)
	needs     string // what the approval needs (plan 50)
	effects   *apiv1.Effects
	cs        *signv1.Signed
	body      *raftv1.Approval
	challenge []byte
}

// Begin signs the change set and makes the approval of the author.
func (p *Prepared) Begin(ctx context.Context) (*PreparedSubmit, error) {
	c := p.c
	user, err := c.User(ctx)
	if err != nil {
		return nil, err
	}
	now := c.Now()
	id, err := c.NewID(ids.ChangeSet)
	if err != nil {
		return nil, err
	}
	cs, err := c.dev.Sign(ctx, sign.PurposeChangeSet, &raftv1.ChangeSet{Version: 1, Id: id, NetworkId: c.networkID,
		BaseRevision: p.Base, Operations: p.ops, AuthorUserId: user, CreatedMs: now.UnixMilli(),
		ExpiresMs: now.Add(ProposalLifetime).UnixMilli()}, c.Session)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(cs.GetBody())
	// The approval signs the effects of the review, with the session as the step-up proof (plans/19).
	body := &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: p.Base,
		EffectsHash: p.Effects.GetEffectsHash(), Decision: raftv1.Approval_DECISION_APPROVE, UserId: user,
		TimeMs: now.UnixMilli(), Session: c.Session}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, err
	}
	ch := sha256.Sum256(raw)
	return &PreparedSubmit{c: c, cs: cs, body: body, challenge: ch[:], second: p.Effects.GetSecondOwner(),
		needs: p.Effects.GetNeeds(), effects: p.Effects}, nil
}

// Challenge is the WebAuthn challenge of the approval.
func (q *PreparedSubmit) Challenge() []byte { return q.challenge }

// ChangeSetHash is the hash of the signed change set (the step-up for it, question 141).
func (q *PreparedSubmit) ChangeSetHash() []byte {
	h := sha256.Sum256(q.cs.GetBody())
	return h[:]
}

// Submit signs the approval (with the passkey assertion over Challenge; nil: none) and submits the change set.
func (q *PreparedSubmit) Submit(ctx context.Context, assertion *raftv1.PasskeyAssertion) (uint64, error) {
	c := q.c
	h := sha256.Sum256(q.cs.GetBody())
	if err := c.stepUpForChange(ctx, h[:], assertion != nil, q.effects, true); err != nil {
		return 0, err
	}
	q.body.Session = c.Session // the session of the step-up for this change set
	body := proto.Clone(q.body).(*raftv1.Approval)
	if assertion != nil {
		raw, err := proto.Marshal(assertion)
		if err != nil {
			return 0, err
		}
		body.WebauthnAssertion = raw
	}
	ap, err := c.dev.Sign(ctx, sign.PurposeApproval, body, c.Session)
	if err != nil {
		return 0, err
	}
	var resp *connect.Response[apiv1.SubmitChangeSetResponse]
	if err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.SubmitChangeSet(ctx, connect.NewRequest(&apiv1.SubmitChangeSetRequest{ChangeSet: q.cs, Approvals: []*signv1.Signed{ap}}))
		return err
	}); err != nil {
		return 0, fmt.Errorf("admin: change set: %w", err)
	}
	switch resp.Msg.GetState() {
	case apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED:
		return 0, &ProposedError{ID: resp.Msg.GetChangeSetId(), SecondOwner: q.second, Requirement: q.needs,
			Guard: GuardOf(q.effects)}
	case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
		return 0, &SigningError{ID: resp.Msg.GetChangeSetId()}
	}
	return resp.Msg.GetRevision(), nil
}

// SigningError is the result of Submit when the change set is approved, but its cluster manifest waits for the
// signatures of the voters (plans/23). The voter nodes sign it automatically.
type SigningError struct{ ID string }

func (e *SigningError) Error() string {
	return "change set " + e.ID + " is approved; its cluster manifest waits for the signatures of the voter nodes " +
		"(magrathea change show " + e.ID + ")"
}

// ProposalLifetime is the time after which a proposed change set expires (plans/11, plans/19).
const ProposalLifetime = 7 * 24 * time.Hour

// ProposedError is the result of Submit when the change set needs more approvals (four-eyes, plans/19): it waits
// as a proposal.
type ProposedError struct {
	ID          string
	SecondOwner bool // the owner rule (plan 44 §3.2): the second approver must be an owner (S-158)
	// Requirement is what the approval needs, from the review (Effects.needs, plan 50); empty from an older node.
	Requirement string
	// Guard: only break-glass applies the change set (a managed scope, plan 43 §7; the guard of plan 50 §5).
	Guard string
}

// GuardOf is the guard of a review: only break-glass applies the change set ("": none; plan 50 §5, plan 43 §7). S-228:
// the field of the review, not a word in a warning.
func GuardOf(e *apiv1.Effects) string { return e.GetGuard() }

// Needs is who must approve the proposal: "a second owner", "a second owner or admin", or two more of them (plan 50).
func (e *ProposedError) Needs() string {
	for _, who := range []string{"two more owners or admins", "two more owners"} {
		if strings.Contains(e.Requirement, who) {
			return who
		}
	}
	if e.SecondOwner {
		return "a second owner"
	}
	return "a second owner or admin"
}

func (e *ProposedError) Error() string {
	if e.Guard != "" {
		return "change set " + e.ID + " is proposed, but it does not apply: " + e.Guard + " (break-glass: magrathea " +
			"change approve -root-key <file> " + e.ID + "; or withdraw it: magrathea change reject " + e.ID + ")"
	}
	return "change set " + e.ID + " is proposed: it needs the approval of " + e.Needs() + " (magrathea change approve " +
		e.ID + ")"
}

// ChangeSets returns the change sets in a state (default: proposed), with their review.
func (c *Client) ChangeSets(ctx context.Context, state apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error) {
	var resp *connect.Response[apiv1.ListChangeSetsResponse]
	err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.ListChangeSets(ctx, connect.NewRequest(&apiv1.ListChangeSetsRequest{State: state}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetChangeSets(), nil
}

// ChangeSet returns a change set with its state, approvals and review.
func (c *Client) ChangeSet(ctx context.Context, id string) (*apiv1.GetChangeSetResponse, error) {
	var resp *connect.Response[apiv1.GetChangeSetResponse]
	err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.GetChangeSet(ctx, connect.NewRequest(&apiv1.GetChangeSetRequest{ChangeSetId: id}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Decide approves or rejects a proposed change set (plans/19). The approval signs the effects of the review now
// (Confirm shows them), with the session as the step-up proof. It returns the state and the revision when the
// change set was applied.
func (c *Client) Decide(ctx context.Context, id string, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	return c.decide(ctx, id, nil, approve, nil)
}

// DecideReviewed is Decide for the change set of a review (S-92): reviewed is the SHA-256 of the body that the
// review showed (Decoded.BodyHash). A node that answers another body for the ID gets no decision.
func (c *Client) DecideReviewed(ctx context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	return c.decide(ctx, id, reviewed, approve, nil)
}

// BreakGlass approves a proposed change set as an owner, with a second signature of the offline root key instead
// of the approval of a second owner or admin (ADR-0035). The server records a security alert.
func (c *Client) BreakGlass(ctx context.Context, id string, root sign.Signer) (*apiv1.ApproveChangeSetResponse, error) {
	return c.decide(ctx, id, nil, true, root)
}

// BreakGlassReason approves with the offline root as BreakGlass, with the reason of the owner and the hash of the
// version of the attestation break-glass that the owner read (plan 47 §7.3; the network requires it).
func (c *Client) BreakGlassReason(ctx context.Context, id string, root sign.Signer, hash []byte, reason string) (*apiv1.ApproveChangeSetResponse, error) {
	p, err := c.PrepareDecision(ctx, id, nil, true)
	if err != nil {
		return nil, err
	}
	p.bgHash, p.bgReason = hash, reason
	return p.submit(ctx, nil, root)
}

func (c *Client) decide(ctx context.Context, id string, reviewed []byte, approve bool, root sign.Signer) (*apiv1.ApproveChangeSetResponse, error) {
	p, err := c.PrepareDecision(ctx, id, reviewed, approve)
	if err != nil {
		return nil, err
	}
	return p.submit(ctx, nil, root)
}

// PendingDecision is an approval or a rejection before its signature. Challenge is the WebAuthn challenge of a
// passkey in the approval (F21 of the security review: the policy webauthn): the SHA-256 of the approval without the
// assertion; the state machine computes the same.
type PendingDecision struct {
	c         *Client
	body      *raftv1.Approval
	Effects   *apiv1.Effects
	challenge []byte
	author    bool   // the user of this decision is the author of the change set
	bgHash    []byte // plan 47 §7.3: the root approval with the reason of the owner
	bgReason  string
}

// Challenge is the WebAuthn challenge of the approval.
func (p *PendingDecision) Challenge() []byte { return p.challenge }

// PrepareDecision makes the approval (approve) or the rejection of a proposed change set (plans/19). The approval
// signs the effects of the review now (Confirm shows them), with the session as the step-up proof. reviewed, if set,
// is the SHA-256 of the body that the review showed (S-92): the decision signs only that body. The ID in the signed
// body must be id.
func (c *Client) PrepareDecision(ctx context.Context, id string, reviewed []byte, approve bool) (*PendingDecision, error) {
	user, err := c.User(ctx)
	if err != nil {
		return nil, err
	}
	got, err := c.ChangeSet(ctx, id)
	if err != nil {
		return nil, err
	}
	// A rejection also of a change set in conflict (release 0.40): else it stays until it expires.
	conflictReject := !approve && got.GetState() == apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT
	if got.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED && !conflictReject {
		return nil, fmt.Errorf("admin: change set %s is %s", id,
			strings.ToLower(strings.TrimPrefix(got.GetState().String(), "CHANGE_SET_STATE_")))
	}
	if approve && c.Confirm != nil {
		if err := c.Confirm(got.GetEffects()); err != nil {
			return nil, err
		}
	}
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(got.GetChangeSet().GetBody(), cs); err != nil {
		return nil, err
	}
	h := sha256.Sum256(got.GetChangeSet().GetBody())
	// S-92 (SR-2026-12-04): one node must not get the decision for another change set than the review showed.
	if cs.GetId() != id {
		return nil, fmt.Errorf("admin: the node answered change set %q for %s", cs.GetId(), id)
	}
	if reviewed != nil && !bytes.Equal(h[:], reviewed) {
		return nil, fmt.Errorf("admin: change set %s changed since the review; read it again", id)
	}
	decision := raftv1.Approval_DECISION_APPROVE
	if !approve {
		decision = raftv1.Approval_DECISION_REJECT
	}
	body := &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: cs.GetBaseRevision(),
		EffectsHash: got.GetEffects().GetEffectsHash(), Decision: decision, UserId: user, TimeMs: c.Now().UnixMilli(),
		Session: c.Session}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, err
	}
	ch := sha256.Sum256(raw)
	return &PendingDecision{c: c, body: body, Effects: got.GetEffects(), challenge: ch[:],
		author: cs.GetAuthorUserId() == user}, nil
}

// Submit signs and sends the decision; assertion is the passkey over Challenge (nil: none).
func (p *PendingDecision) Submit(ctx context.Context, assertion *raftv1.PasskeyAssertion) (*apiv1.ApproveChangeSetResponse, error) {
	return p.submit(ctx, assertion, nil)
}

func (p *PendingDecision) submit(ctx context.Context, assertion *raftv1.PasskeyAssertion, root sign.Signer) (*apiv1.ApproveChangeSetResponse, error) {
	c := p.c
	if p.body.GetDecision() == raftv1.Approval_DECISION_APPROVE {
		if err := c.stepUpForChange(ctx, p.body.GetChangeSetHash(), assertion != nil, p.Effects, p.author); err != nil {
			return nil, err
		}
		p.body.Session = c.Session
	}
	body := proto.Clone(p.body).(*raftv1.Approval)
	if assertion != nil {
		raw, err := proto.Marshal(assertion)
		if err != nil {
			return nil, err
		}
		body.WebauthnAssertion = raw
	}
	ap, err := c.dev.Sign(ctx, sign.PurposeApproval, body, c.Session)
	if err != nil {
		return nil, err
	}
	req := &apiv1.ApproveChangeSetRequest{Approval: ap}
	if root != nil {
		rb := proto.Clone(body).(*raftv1.Approval)
		rb.UserId, rb.Session, rb.WebauthnAssertion = "", nil, nil
		rb.BreakGlassHash, rb.BreakGlassReason = p.bgHash, p.bgReason // plan 47 §7.3
		if req.RootApproval, err = sign.SignMessage(sign.PurposeBreakGlass, rb, root); err != nil {
			return nil, err
		}
	}
	var resp *connect.Response[apiv1.ApproveChangeSetResponse]
	err = c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.ApproveChangeSet(ctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Device returns the device with the name (not revoked).
func (c *Client) Device(ctx context.Context, name string) (*apiv1.Device, error) {
	var resp *connect.Response[apiv1.ListDevicesResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	for _, d := range resp.Msg.GetDevices() {
		if d.GetName() == name && d.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
			return d, nil
		}
	}
	return nil, fmt.Errorf("admin: no device %q", name)
}

// Profiles returns the profiles.
func (c *Client) Profiles(ctx context.Context) ([]*apiv1.Profile, error) {
	var resp *connect.Response[apiv1.ListProfilesResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListProfiles(ctx, connect.NewRequest(&apiv1.ListProfilesRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	return resp.Msg.GetProfiles(), nil
}

// Profile returns the profile with the name, or nil.
func (c *Client) Profile(ctx context.Context, name string) (*apiv1.Profile, error) {
	profiles, err := c.Profiles(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range profiles {
		if p.GetName() == name {
			return p, nil
		}
	}
	return nil, nil
}

// UserID returns the ID of the user with the login.
func (c *Client) UserID(ctx context.Context, login string) (string, error) {
	var resp *connect.Response[apiv1.ListUsersResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListUsers(ctx, connect.NewRequest(&apiv1.ListUsersRequest{}))
		return err
	}); err != nil {
		return "", err
	}
	for _, u := range resp.Msg.GetUsers() {
		if u.GetLogin() == login {
			return u.GetId(), nil
		}
	}
	return "", fmt.Errorf("admin: no user %q", login)
}

// GroupIDs returns the IDs of the groups with the names, in their order, with one list of the groups (plan 67 B6).
func (c *Client) GroupIDs(ctx context.Context, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var resp *connect.Response[apiv1.ListGroupsResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListGroups(ctx, connect.NewRequest(&apiv1.ListGroupsRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	byName := map[string]string{}
	for _, g := range resp.Msg.GetGroups() {
		byName[g.GetName()] = g.GetId()
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		id, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("admin: no group %q", n)
		}
		out = append(out, id)
	}
	return out, nil
}

// GroupID returns the ID of the group with the name.
func (c *Client) GroupID(ctx context.Context, name string) (string, error) {
	var resp *connect.Response[apiv1.ListGroupsResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListGroups(ctx, connect.NewRequest(&apiv1.ListGroupsRequest{}))
		return err
	}); err != nil {
		return "", err
	}
	for _, g := range resp.Msg.GetGroups() {
		if g.GetName() == name {
			return g.GetId(), nil
		}
	}
	return "", fmt.Errorf("admin: no group %q", name)
}

// JoinDescriptor asks the node to sign a join descriptor for the hash of the token, and adds the value (outside the
// signature): the node never sees the value (F21 of the security review).
func (c *Client) JoinDescriptor(ctx context.Context, token string) (string, error) {
	text, _, err := c.JoinDescriptorWait(ctx, token)
	return text, err
}

// JoinDescriptorWait is JoinDescriptor, and the server node whose IP pool lease still has the fixed address of the
// token (question 175; empty: none): the join waits until that node releases it.
func (c *Client) JoinDescriptorWait(ctx context.Context, token string) (string, string, error) {
	var resp *connect.Response[apiv1.MakeJoinDescriptorResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.MakeJoinDescriptor(ctx, connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{
			TokenHash: joindesc.TokenHash(token)}))
		return err
	}); err != nil {
		return "", "", err
	}
	sd, err := joindesc.Parse(resp.Msg.GetText())
	if err != nil {
		return "", "", err
	}
	text, err := joindesc.EncodeText(joindesc.WithToken(sd, token))
	return text, resp.Msg.GetWaitsForNode(), err
}

// Op wraps a domain operation.
func Op(m any) *raftv1.Operation {
	switch v := m.(type) {
	case *raftv1.CreateGroup:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: v}}
	case *raftv1.SetDeviceGroups:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: v}}
	case *raftv1.SetPolicy:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPolicy{SetPolicy: v}}
	case *raftv1.PutProfile:
		return &raftv1.Operation{Op: &raftv1.Operation_PutProfile{PutProfile: v}}
	case *raftv1.CreateToken:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateToken{CreateToken: v}}
	case *raftv1.ApproveDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveDevice{ApproveDevice: v}}
	case *raftv1.SetDeviceState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceState{SetDeviceState: v}}
	case *raftv1.CreateUser:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateUser{CreateUser: v}}
	case *raftv1.SetUserRoles:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserRoles{SetUserRoles: v}}
	case *raftv1.SetUserState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: v}}
	case *raftv1.RenameDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_RenameDevice{RenameDevice: v}}
	case *raftv1.RevokeToken:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeToken{RevokeToken: v}}
	case *raftv1.DeleteGroup:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteGroup{DeleteGroup: v}}
	case *raftv1.SetGroupMembers:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: v}}
	case *raftv1.PutDNSRecord:
		return &raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: v}}
	case *raftv1.DeleteDNSRecord:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteDnsRecord{DeleteDnsRecord: v}}
	case *raftv1.AddNode:
		return &raftv1.Operation{Op: &raftv1.Operation_AddNode{AddNode: v}}
	case *raftv1.SetNodeRole:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRole{SetNodeRole: v}}
	case *raftv1.RemoveNode:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveNode{RemoveNode: v}}
	case *raftv1.SetNodeCredentials:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeCredentials{SetNodeCredentials: v}}
	case *raftv1.SetCredentialNodes:
		return &raftv1.Operation{Op: &raftv1.Operation_SetCredentialNodes{SetCredentialNodes: v}}
	case *raftv1.SetVoterSettings:
		return &raftv1.Operation{Op: &raftv1.Operation_SetVoterSettings{SetVoterSettings: v}}
	case *raftv1.SetReplicaStaleness:
		return &raftv1.Operation{Op: &raftv1.Operation_SetReplicaStaleness{SetReplicaStaleness: v}}
	case *raftv1.RolloutNow:
		return &raftv1.Operation{Op: &raftv1.Operation_RolloutNow{RolloutNow: v}}
	case *raftv1.ContinueRollout:
		return &raftv1.Operation{Op: &raftv1.Operation_ContinueRollout{ContinueRollout: v}}
	case *raftv1.SetTelemetryExport:
		return &raftv1.Operation{Op: &raftv1.Operation_SetTelemetryExport{SetTelemetryExport: v}}
	case *raftv1.PutRoute:
		return &raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: v}}
	case *raftv1.DeleteRoute:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteRoute{DeleteRoute: v}}
	case *raftv1.PutExitNode:
		return &raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: v}}
	case *raftv1.DeleteExitNode:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteExitNode{DeleteExitNode: v}}
	case *raftv1.SetExitOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: v}}
	case *raftv1.SetSetting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetSetting{SetSetting: v}}
	case *raftv1.SetUnmanagedClients:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: v}}
	case *raftv1.AddUnmanagedDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: v}}
	case *raftv1.AuthorizeUnmanagedCertificate:
		return &raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{AuthorizeUnmanagedCertificate: v}}
	case *raftv1.SetNodeGroups:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeGroups{SetNodeGroups: v}}
	case *raftv1.SetNodeRouting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRouting{SetNodeRouting: v}}
	case *raftv1.SetAuthMethods:
		return &raftv1.Operation{Op: &raftv1.Operation_SetAuthMethods{SetAuthMethods: v}}
	case *raftv1.SetStepUpCritical:
		return &raftv1.Operation{Op: &raftv1.Operation_SetStepUpCritical{SetStepUpCritical: v}}
	case *raftv1.SetStepUpEachChange:
		return &raftv1.Operation{Op: &raftv1.Operation_SetStepUpEachChange{SetStepUpEachChange: v}}
	case *raftv1.SetBackupRecipients:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupRecipients{SetBackupRecipients: v}}
	case *raftv1.SetBackupTarget:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupTarget{SetBackupTarget: v}}
	case *raftv1.RemoveBackupTarget:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveBackupTarget{RemoveBackupTarget: v}}
	case *raftv1.CancelBackupTarget:
		return &raftv1.Operation{Op: &raftv1.Operation_CancelBackupTarget{CancelBackupTarget: v}}
	case *raftv1.SetBackupPolicy:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupPolicy{SetBackupPolicy: v}}
	case *raftv1.SetApprovalRequirements:
		return &raftv1.Operation{Op: &raftv1.Operation_SetApprovalRequirements{SetApprovalRequirements: v}}
	case *raftv1.CancelApprovalLowering:
		return &raftv1.Operation{Op: &raftv1.Operation_CancelApprovalLowering{CancelApprovalLowering: v}}
	case *raftv1.RequestNodeKeys:
		return &raftv1.Operation{Op: &raftv1.Operation_RequestNodeKeys{RequestNodeKeys: v}}
	case *raftv1.ApproveNodeKeys:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveNodeKeys{ApproveNodeKeys: v}}
	case *raftv1.ApproveCARotation:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveCaRotation{ApproveCaRotation: v}}
	case *raftv1.SetAuditRetention:
		return &raftv1.Operation{Op: &raftv1.Operation_SetAuditRetention{SetAuditRetention: v}}
	case *raftv1.SetEntitlements:
		return &raftv1.Operation{Op: &raftv1.Operation_SetEntitlements{SetEntitlements: v}}
	case *raftv1.SetConfigAgreement:
		return &raftv1.Operation{Op: &raftv1.Operation_SetConfigAgreement{SetConfigAgreement: v}}
	case *raftv1.SetRoot:
		return &raftv1.Operation{Op: &raftv1.Operation_SetRoot{SetRoot: v}}
	case *raftv1.SetNodeStrictOutbound:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeStrictOutbound{SetNodeStrictOutbound: v}}
	case *raftv1.SetNodeEndpoints:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeEndpoints{SetNodeEndpoints: v}}
	case *raftv1.SetNodeRelay:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: v}}
	case *raftv1.SetDeviceFeatureSettings:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceFeatureSettings{SetDeviceFeatureSettings: v}}
	case *raftv1.HoldDeviceFeature:
		return &raftv1.Operation{Op: &raftv1.Operation_HoldDeviceFeature{HoldDeviceFeature: v}}
	case *raftv1.SetDeviceLifecycle:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLifecycle{SetDeviceLifecycle: v}}
	case *raftv1.SetDebugSession:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDebugSession{SetDebugSession: v}}
	case *raftv1.RemoveUser:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveUser{RemoveUser: v}}
	case *raftv1.SetDebugAllowed:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDebugAllowed{SetDebugAllowed: v}}
	case *raftv1.SetPresence:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: v}}
	case *raftv1.PutIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_PutIdp{PutIdp: v}}
	case *raftv1.RemoveIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveIdp{RemoveIdp: v}}
	case *raftv1.SetUserIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserIdp{SetUserIdp: v}}
	case *raftv1.SetIdentityRules:
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdentityRules{SetIdentityRules: v}}
	case *raftv1.DecideRuleMembership:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideRuleMembership{DecideRuleMembership: v}}
	case *raftv1.SetGroupIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupIdp{SetGroupIdp: v}}
	case *raftv1.SetGroupDescription:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupDescription{SetGroupDescription: v}}
	case *raftv1.ConfirmAccessEntry: // release 0.40 (plan 47 §7.2)
		return &raftv1.Operation{Op: &raftv1.Operation_ConfirmAccessEntry{ConfirmAccessEntry: v}}
	case *raftv1.SetBackupKeyHolder: // release 0.40 (plan 47 §7.4)
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupKeyHolder{SetBackupKeyHolder: v}}
	case *raftv1.AttestBackupKey:
		return &raftv1.Operation{Op: &raftv1.Operation_AttestBackupKey{AttestBackupKey: v}}
	case *raftv1.PutK8SCluster: // release 0.47 (plan 56 §4)
		return &raftv1.Operation{Op: &raftv1.Operation_PutK8SCluster{PutK8SCluster: v}}
	case *raftv1.RemoveK8SCluster:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveK8SCluster{RemoveK8SCluster: v}}
	case *raftv1.PutWorkloadClass:
		return &raftv1.Operation{Op: &raftv1.Operation_PutWorkloadClass{PutWorkloadClass: v}}
	case *raftv1.RemoveWorkloadClass:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveWorkloadClass{RemoveWorkloadClass: v}}
	case *raftv1.CreateWorkloadToken:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateWorkloadToken{CreateWorkloadToken: v}}
	case *raftv1.RevokeWorkloadToken:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeWorkloadToken{RevokeWorkloadToken: v}}
	case *raftv1.SetWorkloadClassState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWorkloadClassState{SetWorkloadClassState: v}}
	case *raftv1.PublishService: // the approval of a waiting request (plan 56 §6)
		return &raftv1.Operation{Op: &raftv1.Operation_PublishService{PublishService: v}}
	case *raftv1.UnpublishService:
		return &raftv1.Operation{Op: &raftv1.Operation_UnpublishService{UnpublishService: v}}
	case *raftv1.CreateProposer: // release 0.40 (plan 43 §6)
		return &raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: v}}
	case *raftv1.RevokeProposer:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeProposer{RevokeProposer: v}}
	case *raftv1.CreateGatekeeper: // release 0.60 (plan 79 §4.7)
		return &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: v}}
	case *raftv1.SetGatekeeper:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGatekeeper{SetGatekeeper: v}}
	case *raftv1.RotateGatekeeperKey:
		return &raftv1.Operation{Op: &raftv1.Operation_RotateGatekeeperKey{RotateGatekeeperKey: v}}
	case *raftv1.PauseGatekeeper:
		return &raftv1.Operation{Op: &raftv1.Operation_PauseGatekeeper{PauseGatekeeper: v}}
	case *raftv1.ResumeGatekeeper:
		return &raftv1.Operation{Op: &raftv1.Operation_ResumeGatekeeper{ResumeGatekeeper: v}}
	case *raftv1.RevokeGatekeeper:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeGatekeeper{RevokeGatekeeper: v}}
	case *raftv1.ExemptDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ExemptDevice{ExemptDevice: v}}
	case *raftv1.DecideGatekeeperHold:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideGatekeeperHold{DecideGatekeeperHold: v}}
	case *raftv1.SetManagedScopes:
		return &raftv1.Operation{Op: &raftv1.Operation_SetManagedScopes{SetManagedScopes: v}}
	case *raftv1.SetEdgeAttachment:
		return &raftv1.Operation{Op: &raftv1.Operation_SetEdgeAttachment{SetEdgeAttachment: v}}
	case *raftv1.DecideScimHold:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideScimHold{DecideScimHold: v}}
	case *raftv1.SetScimToken:
		return &raftv1.Operation{Op: &raftv1.Operation_SetScimToken{SetScimToken: v}}
	case *raftv1.SetRequestAccess:
		return &raftv1.Operation{Op: &raftv1.Operation_SetRequestAccess{SetRequestAccess: v}}
	case *raftv1.SetWebhook:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWebhook{SetWebhook: v}}
	case *raftv1.PutDocument: // release 0.35 (plan 47)
		return &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: v}}
	case *raftv1.SetDocumentRequired:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDocumentRequired{SetDocumentRequired: v}}
	case *raftv1.RetireDocument:
		return &raftv1.Operation{Op: &raftv1.Operation_RetireDocument{RetireDocument: v}}
	case *raftv1.EnforceDocument:
		return &raftv1.Operation{Op: &raftv1.Operation_EnforceDocument{EnforceDocument: v}}
	case *raftv1.SetOidcRoleDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_SetOidcRoleDevice{SetOidcRoleDevice: v}}
	case *raftv1.SetOidcLocalCredentials:
		return &raftv1.Operation{Op: &raftv1.Operation_SetOidcLocalCredentials{SetOidcLocalCredentials: v}}
	case *raftv1.RemoveLocalCredentials:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveLocalCredentials{RemoveLocalCredentials: v}}
	case *raftv1.ConfirmOidcDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ConfirmOidcDevice{ConfirmOidcDevice: v}}
	case *raftv1.SetPathReports:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPathReports{SetPathReports: v}}
	case *raftv1.SetDeviceLimit:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLimit{SetDeviceLimit: v}}
	case *raftv1.SetNetworkIdle:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNetworkIdle{SetNetworkIdle: v}}
	case *raftv1.SetIdleLimit:
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdleLimit{SetIdleLimit: v}}
	case *raftv1.ConfirmDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ConfirmDevice{ConfirmDevice: v}}
	case *raftv1.DecideAccessRequest:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideAccessRequest{DecideAccessRequest: v}}
	case *raftv1.EnableDeviceFeature:
		return &raftv1.Operation{Op: &raftv1.Operation_EnableDeviceFeature{EnableDeviceFeature: v}}
	case *raftv1.SetWireGuardRanges:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardRanges{SetWireGuardRanges: v}}
	case *raftv1.SetWireGuardGate:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardGate{SetWireGuardGate: v}}
	case *raftv1.PutWireGuardBridge:
		return &raftv1.Operation{Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: v}}
	case *raftv1.DeleteWireGuardBridge:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteWireGuardBridge{DeleteWireGuardBridge: v}}
	case *raftv1.SetWireGuardOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardOffer{SetWireGuardOffer: v}}
	case *raftv1.AddWireGuardPeer:
		return &raftv1.Operation{Op: &raftv1.Operation_AddWireGuardPeer{AddWireGuardPeer: v}}
	case *raftv1.ApproveWireGuardPeer:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveWireGuardPeer{ApproveWireGuardPeer: v}}
	case *raftv1.RenewWireGuardPeer:
		return &raftv1.Operation{Op: &raftv1.Operation_RenewWireGuardPeer{RenewWireGuardPeer: v}}
	case *raftv1.RekeyWireGuardPeer:
		return &raftv1.Operation{Op: &raftv1.Operation_RekeyWireGuardPeer{RekeyWireGuardPeer: v}}
	case *raftv1.RevokeWireGuardPeer:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeWireGuardPeer{RevokeWireGuardPeer: v}}
	case *raftv1.RekeyWireGuardBridge:
		return &raftv1.Operation{Op: &raftv1.Operation_RekeyWireGuardBridge{RekeyWireGuardBridge: v}}
	case *raftv1.SetDeviceServices:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: v}}
	case *raftv1.PutServiceOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_PutServiceOffer{PutServiceOffer: v}}
	case *raftv1.PutService:
		return &raftv1.Operation{Op: &raftv1.Operation_PutService{PutService: v}}
	case *raftv1.RemoveService:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveService{RemoveService: v}}
	case *raftv1.ApproveService:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveService{ApproveService: v}}
	case *raftv1.SetServiceReporting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetServiceReporting{SetServiceReporting: v}}
	}
	panic(fmt.Sprintf("admin: no operation for %T", m))
}

// Revisions returns the newest revisions, with their operations and undo operations (the details and the roll back
// of the frontends).
func (c *Client) Revisions(ctx context.Context, limit uint32) ([]*apiv1.Revision, error) {
	var resp *connect.Response[apiv1.ListRevisionsResponse]
	err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.ListRevisions(ctx, connect.NewRequest(&apiv1.ListRevisionsRequest{Limit: limit, Operations: true}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetRevisions(), nil
}

// Revision returns a revision with its operations and undo operations.
func (c *Client) Revision(ctx context.Context, n uint64) (*apiv1.Revision, error) {
	var resp *connect.Response[apiv1.GetRevisionResponse]
	err := c.change(ctx, func(s apiv1connect.ChangeServiceClient) error {
		var err error
		resp, err = s.GetRevision(ctx, connect.NewRequest(&apiv1.GetRevisionRequest{Number: n}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetRevision(), nil
}

// Rollback reverts revision n with a new change set (plans/11). It returns the new revision.
func (c *Client) Rollback(ctx context.Context, n uint64) (uint64, error) {
	r, err := c.Revision(ctx, n)
	if err != nil {
		return 0, err
	}
	if n == 0 || !r.GetReversible() {
		return 0, fmt.Errorf("admin: revision %d can not be reverted (an operation has no inverse: a deletion, a revocation, an approval, a new user or profile)", n)
	}
	return c.Submit(ctx, r.GetUndo()...)
}

// ChainOK reports whether the revisions (newest first, consecutive) link by their hashes (plans/11).
func ChainOK(revs []*apiv1.Revision) bool {
	for i := 0; i+1 < len(revs); i++ {
		if revs[i].GetNumber() != revs[i+1].GetNumber()+1 || string(revs[i].GetPrevHash()) != string(revs[i+1].GetHash()) {
			return false
		}
	}
	return true
}

// AuditEvents returns the replicated audit events since the time since, the oldest first (plans/11).
func (c *Client) AuditEvents(ctx context.Context, since time.Time) ([]*apiv1.AuditEvent, error) {
	var out []*apiv1.AuditEvent
	page := ""
	for {
		var resp *connect.Response[apiv1.ListAuditEventsResponse]
		err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			var err error
			resp, err = s.ListAuditEvents(ctx, connect.NewRequest(&apiv1.ListAuditEventsRequest{SinceMs: since.UnixMilli(),
				PageToken: page, PageSize: 1000}))
			return err
		})
		if err != nil {
			return nil, err
		}
		out = append(out, resp.Msg.GetEvents()...)
		if page = resp.Msg.GetNextPageToken(); page == "" {
			return out, nil
		}
	}
}

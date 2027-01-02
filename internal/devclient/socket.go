package devclient

import (
	"os"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/errtext"
	"golang.org/x/term"

	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"connectrpc.com/connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/hint"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// Socket is the agent socket (plans/13): the agent signs for the frontend and puts its operating-system user into
// the signatures.
type Socket struct {
	local localv1connect.LocalAgentServiceClient
	id    *localv1.GetIdentityResponse
	now   func() time.Time // tests; nil: the clock

	mu       sync.Mutex
	lastBase string    // the address that answered last (the owner, 2026-12-10)
	lastAt   time.Time // its time
}

// lastBaseFor is how long the address that answered last comes first (as in the agent).
const lastBaseFor = time.Minute

func (s *Socket) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

// ordered returns the targets with the address that answered last first, for a minute; else the order of the agent
// (the overlay last when it can not work).
func (s *Socket) ordered(targets []*localv1.Target) []*localv1.Target {
	s.mu.Lock()
	base, at := s.lastBase, s.lastAt
	s.mu.Unlock()
	if base == "" || s.clock().Sub(at) > lastBaseFor {
		return targets
	}
	out := make([]*localv1.Target, 0, len(targets))
	for _, t := range targets {
		if t.GetBase() == base {
			out = append(out, t)
		}
	}
	for _, t := range targets {
		if t.GetBase() != base {
			out = append(out, t)
		}
	}
	return out
}

// ErrOlderAgent: the agent of this device does not know a call of this frontend (release 0.19, plan 33).
var ErrOlderAgent = errors.New("the agent on this device is older than this frontend: restart the agent " +
	"(" + hint.RestartAgent + ") or update it")

// olderAgent turns the answer "unimplemented" of the agent socket into ErrOlderAgent: for example the web GUI of a
// new package while the running agent is still the old binary.
func olderAgent(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		resp, err := next(ctx, req)
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return nil, fmt.Errorf("%w (%s)", ErrOlderAgent, req.Spec().Procedure)
		}
		return resp, err
	}
}

// idleConnTimeout closes an idle connection of the agent socket: the agent limits the open connections of each user
// (S-80), and a frontend that dials again and again (the tray) must not keep them.
var idleConnTimeout = 5 * time.Second

// socketClient is the HTTP client of the agent socket at path. ADR-0069: a frontend with a terminal or a graphical
// session lets polkit ask the user for a password (the header of the agent).
func socketClient(path string) *http.Client {
	var rt http.RoundTripper = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := dialAgent(ctx, path)
		if err != nil {
			return nil, errtext.Agent(err) // the frontends name the agent, not a server node (plan 67 B8)
		}
		return c, nil
	}, IdleConnTimeout: idleConnTimeout}
	if interactiveSession() {
		rt = interactiveTransport{rt}
	}
	return &http.Client{Transport: rt}
}

// interactiveHeader is the header of the agent (agent.InteractiveHeader) for a frontend that can show a dialog.
const interactiveHeader = "Magrathea-Interactive"

type interactiveTransport struct{ next http.RoundTripper }

func (t interactiveTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(interactiveHeader, "1")
	return t.next.RoundTrip(r)
}

// interactiveSession reports whether this process has a terminal or a graphical session (a polkit agent can ask).
func interactiveSession() bool {
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return true
	}
	return term.IsTerminal(int(os.Stdin.Fd())) // not each character device: /dev/null is one too
}

// maxAnswer is the largest answer of the agent that a client reads (S-247: also the root service magrathea hooks).
const maxAnswer = 16 << 20

// DialSocket connects to the agent socket at path.
func DialSocket(ctx context.Context, path string) (*Socket, error) {
	h := socketClient(path)
	s := &Socket{local: localv1connect.NewLocalAgentServiceClient(h, "http://agent",
		connect.WithInterceptors(connect.UnaryInterceptorFunc(olderAgent)), connect.WithReadMaxBytes(maxAnswer))}
	resp, err := s.local.GetIdentity(ctx, connect.NewRequest(&localv1.GetIdentityRequest{}))
	if err != nil {
		return nil, err
	}
	s.id = resp.Msg
	return s, nil
}

func (s *Socket) Identity(context.Context) (string, string, string, error) {
	return s.id.GetDeviceId(), s.id.GetNetworkId(), s.id.GetOsUser(), nil
}

// CredentialKey returns the credential key of the network that the agent checked (ADR-0078, S-157).
// CheckAttachment asks the agent to check an attachment (plan 60 §3.4).
func (s *Socket) CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error) {
	resp, err := s.local.CheckAttachment(ctx, connect.NewRequest(&localv1.CheckAttachmentRequest{Document: d,
		Index: uint32(index)}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (s *Socket) CredentialKey(ctx context.Context) (*[32]byte, error) {
	resp, err := s.local.GetCredentialKey(ctx, connect.NewRequest(&localv1.GetCredentialKeyRequest{}))
	if err != nil {
		return nil, err
	}
	if len(resp.Msg.GetPublicKey()) != 32 {
		return nil, errors.New("the agent gave no valid credential key")
	}
	var k [32]byte
	copy(k[:], resp.Msg.GetPublicKey())
	return &k, nil
}

func (s *Socket) Call(ctx context.Context, session string, fn func(h *http.Client, base string) error) error {
	header := func(node string) func(method, path string, hash [32]byte) (string, error) {
		return func(method, path string, hash [32]byte) (string, error) {
			// The self-revocation needs no signed request (its body is signed by the device that leaves), and the
			// agent does not sign requests for its path (P-01): an admin sends the text of another device.
			if path == apiv1connect.EnrollServiceLeaveNetworkProcedure {
				return "", nil
			}
			resp, err := s.local.SignRequestHeader(ctx, connect.NewRequest(&localv1.SignRequestHeaderRequest{Method: method,
				Path: path, BodySha256: hash[:], NodeId: node}))
			if err != nil {
				return "", err
			}
			return resp.Msg.GetHeader(), nil
		}
	}
	targets := s.id.GetTargets()
	if len(targets) == 0 { // an agent before 0.6: the node of the join descriptor
		for _, b := range s.id.GetBases() {
			targets = append(targets, &localv1.Target{Base: b, Pins: s.id.GetPins()})
		}
	}
	var err error
	only := agent.NodeFrom(ctx)
	for _, t := range s.ordered(targets) {
		if only != "" && t.GetNodeId() != only {
			continue
		}
		h := &http.Client{Transport: &apiclient.SigningTransport{Base: apiclient.Pinned(t.GetPins()), Header: header(t.GetNodeId()),
			Session: session}}
		err = fn(h, t.GetBase())
		h.CloseIdleConnections() // a client for each call: no idle connection stays on the node (S-04)
		if !agent.Retryable(ctx, err) {
			if err == nil {
				s.mu.Lock()
				s.lastBase, s.lastAt = t.GetBase(), s.clock()
				s.mu.Unlock()
			}
			return err
		}
	}
	if err == nil {
		err = errors.New("admin: the agent knows no address of the node")
	}
	return err
}

func (s *Socket) Sign(ctx context.Context, purpose sign.Purpose, msg proto.Message, session *signv1.Signed) (*signv1.Signed, error) {
	body, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	resp, err := s.local.Sign(ctx, connect.NewRequest(&localv1.SignRequest{Purpose: string(purpose), Body: body, Session: session}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSigned(), nil
}

// SetExit selects the exit node of this device (plans/24): a name, off, or default.
func (s *Socket) SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error) {
	resp, err := s.local.SetExit(ctx, connect.NewRequest(&localv1.SetExitRequest{Selection: selection}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetExit(), nil
}

// ErrNoWatch: the agent is older than release 0.29 and has no WatchStatus; the caller polls Status.
var ErrNoWatch = errors.New("the agent has no WatchStatus (older than release 0.29)")

// WatchStatus is the status as a long-poll (release 0.29, plan 37): at once when known differs, else when the status
// changes or after wait. An older agent gives ErrNoWatch.
func (s *Socket) WatchStatus(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error) {
	resp, err := s.local.WatchStatus(ctx, connect.NewRequest(&localv1.WatchStatusRequest{KnownHash: known,
		WaitMs: wait.Milliseconds()}))
	if connect.CodeOf(err) == connect.CodeUnimplemented || errors.Is(err, ErrOlderAgent) { // the interceptor olderAgent
		return nil, "", ErrNoWatch
	}
	if err != nil {
		return nil, "", err
	}
	return resp.Msg.GetStatus(), resp.Msg.GetHash(), nil
}

// CloseTunnel closes the tunnel of this device to peer, or all tunnels but the ones to the server nodes (release
// 0.28, plan 36): the next packet builds it again. It returns the names of the closed tunnels.
func (s *Socket) CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error) {
	resp, err := s.local.CloseTunnel(ctx, connect.NewRequest(&localv1.CloseTunnelRequest{Peer: peer, All: all}))
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return nil, fmt.Errorf("the agent of this device is older than release 0.28: update it, or restart Nebula")
	}
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetClosed(), nil
}

// Settings returns the client settings of this device with the overrides (plans/24).
func (s *Socket) Settings(ctx context.Context) (*localv1.GetSettingsResponse, error) {
	resp, err := s.local.GetSettings(ctx, connect.NewRequest(&localv1.GetSettingsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// SetOverride sets (value JSON) or removes (empty value; or all) an override of this device.
func (s *Socket) SetOverride(ctx context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error) {
	resp, err := s.local.SetOverride(ctx, connect.NewRequest(&localv1.SetOverrideRequest{Key: key, Value: value, ResetAll: all}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSettings(), nil
}

// SetAdvanced turns the advanced mode of this device on (confirmed) or off.
func (s *Socket) SetAdvanced(ctx context.Context, on, confirmed bool) (*localv1.GetSettingsResponse, error) {
	resp, err := s.local.SetAdvanced(ctx, connect.NewRequest(&localv1.SetAdvancedRequest{On: on, Confirmed: confirmed}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSettings(), nil
}

// SetConnectedFor is SetConnected of root for the user of a NetworkManager profile (S-132): the agent applies the
// rule of the joiner to that user.
func (s *Socket) SetConnectedFor(ctx context.Context, connected bool, user string) error {
	_, err := s.local.SetConnected(ctx, connect.NewRequest(&localv1.SetConnectedRequest{Connected: connected, ForUser: user}))
	return err
}

// SetConnected connects or disconnects this device (release 0.33, ADR-0066).
func (s *Socket) SetConnected(ctx context.Context, connected bool) error {
	_, err := s.local.SetConnected(ctx, connect.NewRequest(&localv1.SetConnectedRequest{Connected: connected}))
	return err
}

// Forget is "Forget network" (release 0.33, plan 41 §2.2). The call can ask polkit for the password of the user.
func (s *Socket) Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error) {
	resp, err := s.local.Forget(ctx, connect.NewRequest(&localv1.ForgetRequest{NetworkName: network, LocalOnly: localOnly}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// ConnectionText describes the switch of the user in the status (ADR-0066): empty when connected.
func ConnectionText(st *localv1.GetStatusResponse) string {
	if st.GetDisconnectedMs() == 0 {
		return ""
	}
	return "disconnected by " + st.GetDisconnectedBy() + " at " +
		time.UnixMilli(st.GetDisconnectedMs()).Local().Format(time.DateTime) + " (magrathea connect)"
}

// RenewNow lets the agent renew at once after a login on this device (plan 68 §4.6); cleared: the agent removed the
// mark of connection.end_session.
func (s *Socket) RenewNow(ctx context.Context) (cleared bool, err error) {
	resp, err := s.local.RenewNow(ctx, connect.NewRequest(&localv1.RenewNowRequest{}))
	if err != nil {
		return false, err
	}
	return resp.Msg.GetMarkCleared(), nil
}

// OperationalInUse reports whether the operational certificate of the status is in use and valid after now (plan 68
// §4.6: the end of "Renewing the network access …").
func OperationalInUse(st *localv1.GetStatusResponse, now time.Time) bool {
	for _, c := range st.GetCertificates() {
		if c.GetKind() == "operational" && c.GetInUse() && c.GetNotAfterMs() > now.UnixMilli() {
			return true
		}
	}
	return false
}

func (s *Socket) Status(ctx context.Context) (*localv1.GetStatusResponse, error) {
	resp, err := s.local.GetStatus(ctx, connect.NewRequest(&localv1.GetStatusRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// SetDebug turns the debug session of this device on or off, or changes the permanent MCP consent (release 0.17).
func (s *Socket) SetDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	resp, err := s.local.SetDebug(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDebug(), nil
}

// Debug returns the debug session of this device and the queries of the debuggers.
func (s *Socket) Debug(ctx context.Context) (*localv1.GetDebugResponse, error) {
	resp, err := s.local.GetDebug(ctx, connect.NewRequest(&localv1.GetDebugRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// SetServiceReporting is the local consent of a service device to the reporting grant (release 0.53, plan 65 §3.5):
// the version with the hash and the classes (empty: all); only root.
func (s *Socket) SetServiceReporting(ctx context.Context, id string, hash []byte, classes []string) error {
	_, err := s.local.SetGrant(ctx, connect.NewRequest(&localv1.SetGrantRequest{DocumentId: id, Hash: hash, Accept: true,
		Classes: classes}))
	return err
}

// SentReports returns the reports that this device sent in the last 24 hours (release 0.53, plan 65 §7).
func (s *Socket) SentReports(ctx context.Context) ([]*localv1.SentReport, error) {
	resp, err := s.local.ListSentReports(ctx, connect.NewRequest(&localv1.ListSentReportsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetReports(), nil
}

// ListGrants returns the debug grants of this device with their texts, checked by the agent (release 0.40).
func (s *Socket) ListGrants(ctx context.Context) ([]*localv1.LocalGrant, error) {
	resp, err := s.local.ListGrants(ctx, connect.NewRequest(&localv1.ListGrantsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetGrants(), nil
}

// SetGrant accepts the version with the hash of a debug grant, or withdraws it (release 0.40).
func (s *Socket) SetGrant(ctx context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error) {
	resp, err := s.local.SetGrant(ctx, connect.NewRequest(&localv1.SetGrantRequest{DocumentId: id, Hash: hash, Accept: accept}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDebug(), nil
}

// EndDebug ends the debug session of this device, also the session of an admin (release 0.40: the action use). An
// agent of an earlier release has no EndDebug: then SetDebug off.
func (s *Socket) EndDebug(ctx context.Context) (*localv1.GetDebugResponse, error) {
	resp, err := s.local.EndDebug(ctx, connect.NewRequest(&localv1.EndDebugRequest{}))
	if code := connect.CodeOf(err); code == connect.CodeNotFound || code == connect.CodeUnimplemented {
		return s.SetDebug(ctx, &localv1.SetDebugRequest{})
	}
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDebug(), nil
}

// Local is the client of the socket (for the calls without a function here).
func (s *Socket) Local() localv1connect.LocalAgentServiceClient { return s.local }

// WaitNebula waits until Nebula of this device runs, at most limit (DOCS-FLOWS-13). It gives the last status, with
// the Nebula error that stayed until the end of the time; ok is true when Nebula runs. An agent without WatchStatus
// is polled each second.
func (s *Socket) WaitNebula(ctx context.Context, limit time.Duration) (st *localv1.GetStatusResponse, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	known, poll := "", false
	for {
		var next *localv1.GetStatusResponse
		if !poll {
			wait := min(time.Until(deadlineOf(ctx)), 5*time.Second)
			next, known, err = s.WatchStatus(ctx, known, wait)
			if errors.Is(err, ErrNoWatch) {
				poll, err = true, nil
				continue
			}
		} else {
			next, err = s.Status(ctx)
		}
		if err != nil {
			if ctx.Err() != nil {
				return st, false, nil // the time ended: the last status (nil without a status)
			}
			return st, false, err
		}
		st = next
		// Only Nebula that runs ends the wait. Right after a connect, the status can still have the error of the stopped
		// Nebula (its socket is not there yet): an error counts only when it stays until the end of the time.
		if st.GetNebulaRunning() {
			return st, true, nil
		}
		if poll {
			select {
			case <-ctx.Done():
				return st, false, nil
			case <-time.After(time.Second):
			}
		} else if ctx.Err() != nil {
			return st, false, nil
		}
	}
}

func deadlineOf(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}

// errNoCapture is the error of an agent without the local diagnostic capture (before release 0.59).
var errNoCapture = errors.New("the agent of this device has no local diagnostic capture: update it to release 0.59 or later")

// captureErr gives errNoCapture for an agent without the calls (its socket answers an unknown call with 404:
// Unimplemented).
func captureErr(err error) error {
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return errNoCapture
	}
	return err
}

// Capture returns the state of the local diagnostic capture (plan 75).
func (s *Socket) Capture(ctx context.Context) (*localv1.CaptureStatus, error) {
	resp, err := s.local.GetCapture(ctx, connect.NewRequest(&localv1.GetCaptureRequest{}))
	if err != nil {
		return nil, captureErr(err)
	}
	return resp.Msg.GetStatus(), nil
}

// StartCapture starts a local diagnostic capture for d (0: the default of the agent).
func (s *Socket) StartCapture(ctx context.Context, d time.Duration) (*localv1.CaptureStatus, error) {
	resp, err := s.local.StartCapture(ctx, connect.NewRequest(&localv1.StartCaptureRequest{DurationMs: d.Milliseconds()}))
	if err != nil {
		return nil, captureErr(err)
	}
	return resp.Msg.GetStatus(), nil
}

// StopCapture stops the local diagnostic capture.
func (s *Socket) StopCapture(ctx context.Context) (*localv1.CaptureStatus, error) {
	resp, err := s.local.StopCapture(ctx, connect.NewRequest(&localv1.StopCaptureRequest{}))
	if err != nil {
		return nil, captureErr(err)
	}
	return resp.Msg.GetStatus(), nil
}

// DeleteCapture deletes the capture file.
func (s *Socket) DeleteCapture(ctx context.Context) error {
	_, err := s.local.DeleteCapture(ctx, connect.NewRequest(&localv1.DeleteCaptureRequest{}))
	return captureErr(err)
}

// ExportCapture writes the capture file to w (in pieces of the agent) and returns its size.
func (s *Socket) ExportCapture(ctx context.Context, w io.Writer) (int64, error) {
	var off int64
	for {
		resp, err := s.local.ExportCapture(ctx, connect.NewRequest(&localv1.ExportCaptureRequest{Offset: off}))
		if err != nil {
			return off, captureErr(err)
		}
		if _, err := w.Write(resp.Msg.GetData()); err != nil {
			return off, err
		}
		off += int64(len(resp.Msg.GetData()))
		if off >= resp.Msg.GetSize() {
			return off, nil
		}
		if len(resp.Msg.GetData()) == 0 {
			return off, errors.New("the export of the capture stopped (the file changed?)")
		}
	}
}

// ProveDevice asks the agent for a proof of the device ID for the audience (plan 79 §4.11). consent: the user agreed
// to proofs for this audience (the first proof).
func (s *Socket) ProveDevice(ctx context.Context, audience string, data, nonce []byte, consent bool) (*localv1.ProveDeviceResponse, error) {
	resp, err := s.local.ProveDevice(ctx, connect.NewRequest(&localv1.ProveDeviceRequest{Audience: audience, Data: data,
		Nonce: nonce, Consent: consent}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// ForgetProofAudience withdraws the consent to proofs for the audience; removed is false when there was none.
func (s *Socket) ForgetProofAudience(ctx context.Context, audience string) (removed bool, err error) {
	resp, err := s.local.ForgetProofAudience(ctx, connect.NewRequest(&localv1.ForgetProofAudienceRequest{Audience: audience}))
	if err != nil {
		return false, err
	}
	return resp.Msg.GetRemoved(), nil
}

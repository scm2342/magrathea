package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/term"
	"google.golang.org/protobuf/proto"
)

// Device is the device that the frontend acts through: it signs requests and objects with the device key.
type Device interface {
	// Identity returns the device ID, the network ID and the operating-system user of the frontend.
	Identity(ctx context.Context) (deviceID, networkID, osUser string, err error)
	// Call runs fn with an HTTP client for each address of the node (signed requests with the session header).
	Call(ctx context.Context, session string, fn func(h *http.Client, base string) error) error
	// Sign signs an object for the purpose; session is the session of the frontend (the agent socket checks it).
	Sign(ctx context.Context, purpose sign.Purpose, msg proto.Message, session *signv1.Signed) (*signv1.Signed, error)
	// Status returns the status of this device: certificates and Nebula tunnels (plans/20).
	Status(ctx context.Context) (*localv1.GetStatusResponse, error)
	// SetExit selects the exit node of this device in the running agent (plans/24).
	SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error)
	// CloseTunnel closes a tunnel of this device, or all but the ones to the server nodes (release 0.28).
	CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error)
	// SetConnected connects or disconnects this device (release 0.33, ADR-0066).
	SetConnected(ctx context.Context, connected bool) error
	// Forget is "Forget network" (release 0.33, plan 41 §2.2): the self-revocation, then the deletion of the state.
	Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error)
	// Debug and SetDebug: the debug session of this device (release 0.17, plans/29).
	Debug(ctx context.Context) (*localv1.GetDebugResponse, error)
	SetDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error)
}

// Direct is the device key in the state directory of the agent (the agent user itself, and tests).
type Direct struct {
	Agent  *agent.Agent // loaded
	OSUser string
}

func (d *Direct) Identity(context.Context) (string, string, string, error) {
	_, dev, net := d.Agent.Identity()
	return dev, net, d.OSUser, nil
}

func (d *Direct) Call(ctx context.Context, session string, fn func(h *http.Client, base string) error) error {
	return d.Agent.CallAs(ctx, d.OSUser, session, fn)
}

func (d *Direct) Status(context.Context) (*localv1.GetStatusResponse, error) {
	return d.Agent.Status(), nil
}

// SetExit needs the running agent: the agent of Direct is a copy that does not run.
func (d *Direct) SetExit(context.Context, string) (*localv1.LocalExit, error) {
	return nil, errors.New("admin: the exit node selection needs the agent socket (magrathea exit, as a member of its group)")
}

// CloseTunnel needs the running agent, as SetExit.
func (d *Direct) CloseTunnel(context.Context, string, bool) ([]string, error) {
	return nil, errors.New("admin: closing a tunnel needs the agent socket (magrathea tunnel close, with the right of the settings)")
}

// SetConnected needs the running agent, as SetExit.
func (d *Direct) SetConnected(context.Context, bool) error {
	return errors.New("admin: the switch needs the agent socket (magrathea connect, magrathea disconnect)")
}

// Forget needs the running agent.
func (d *Direct) Forget(context.Context, string, bool) (*localv1.ForgetResponse, error) {
	return nil, errors.New("admin: \"Forget network\" needs the agent socket (magrathea forget)")
}

func (d *Direct) Debug(context.Context) (*localv1.GetDebugResponse, error) {
	return d.Agent.DebugStatus(), nil
}

// SetDebug needs the running agent, as SetExit.
func (d *Direct) SetDebug(context.Context, *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	return nil, errors.New("admin: the debug mode needs the agent socket (magrathea debug, as a member of its group)")
}

func (d *Direct) Sign(_ context.Context, purpose sign.Purpose, msg proto.Message, _ *signv1.Signed) (*signv1.Signed, error) {
	s, _, _ := d.Agent.Identity()
	return sign.SignMessage(purpose, msg, s)
}

// Socket is the agent socket (plans/13): the agent signs for the frontend and puts its operating-system user into
// the signatures.
type Socket struct {
	local localv1connect.LocalAgentServiceClient
	id    *localv1.GetIdentityResponse
}

// ErrOlderAgent: the agent of this device does not know a call of this frontend (release 0.19, plan 33).
var ErrOlderAgent = errors.New("the agent on this device is older than this frontend: restart the agent " +
	"(sudo systemctl restart magrathea-agent) or update it")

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

// socketClient is the HTTP client of the agent socket at path. ADR-0069: a frontend with a terminal or a graphical
// session lets polkit ask the user for a password (the header of the agent).
func socketClient(path string) *http.Client {
	var rt http.RoundTripper = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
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

// DialSocket connects to the agent socket at path.
func DialSocket(ctx context.Context, path string) (*Socket, error) {
	h := socketClient(path)
	s := &Socket{local: localv1connect.NewLocalAgentServiceClient(h, "http://agent",
		connect.WithInterceptors(connect.UnaryInterceptorFunc(olderAgent)))}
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
	for _, t := range targets {
		if only != "" && t.GetNodeId() != only {
			continue
		}
		h := &http.Client{Transport: &apiclient.SigningTransport{Base: apiclient.Pinned(t.GetPins()), Header: header(t.GetNodeId()),
			Session: session}}
		err = fn(h, t.GetBase())
		h.CloseIdleConnections() // a client for each call: no idle connection stays on the node (S-04)
		if !agent.Retryable(ctx, err) {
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
	if connect.CodeOf(err) == connect.CodeUnimplemented {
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

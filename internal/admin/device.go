package admin

import (
	"context"
	"errors"
	"net/http"

	"github.com/scm2342/magrathea/internal/devclient"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/sign"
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
	// CredentialKey returns the credential key of the network that the agent checked: the key of a statement of
	// the voters (ADR-0078, S-157). The frontends encrypt secrets only to it.
	CredentialKey(ctx context.Context) (*[32]byte, error)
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

func (d *Direct) CredentialKey(ctx context.Context) (*[32]byte, error) {
	return d.Agent.CredentialKey(ctx, d.OSUser)
}

// CheckAttachment is the check of the agent (plan 60 §3.4).
func (d *Direct) CheckAttachment(ctx context.Context, doc *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error) {
	return d.Agent.CheckAttachment(ctx, d.OSUser, doc, uint32(index))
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

// The client of the agent socket is in internal/devclient (release 0.33: the minimal build magrathea-agent has no
// admin client); these names stay for the frontends.
type (
	Socket        = devclient.Socket
	OnboardSocket = devclient.OnboardSocket
)

var (
	DialSocket     = devclient.DialSocket
	DialOnboard    = devclient.DialOnboard
	ConnectionText = devclient.ConnectionText
	IdleNotices    = devclient.IdleNotices
	PathText       = devclient.PathText
	PathCounts     = devclient.PathCounts
	ErrOlderAgent  = devclient.ErrOlderAgent
	ErrNoWatch     = devclient.ErrNoWatch
)

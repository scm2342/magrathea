package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"google.golang.org/protobuf/proto"
)

// Devices returns the devices of the network: pending and quarantined first, then by name (plans/19).
func (c *Client) Devices(ctx context.Context) ([]*apiv1.Device, error) {
	var out []*apiv1.Device
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		if err == nil {
			out = resp.Msg.GetDevices()
		}
		return err
	})
	return out, err
}

// Hosts returns the devices and the server nodes (plan 26: hosts of the kind "node", after the devices), for the
// views. Commands that change a device use Device, which never returns a node.
func (c *Client) Hosts(ctx context.Context) ([]*apiv1.Device, error) {
	var out []*apiv1.Device
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{IncludeNodes: true}))
		if err == nil {
			out = resp.Msg.GetDevices()
		}
		return err
	})
	return out, err
}

// Users returns the users of the network.
func (c *Client) Users(ctx context.Context) ([]*apiv1.User, error) { return c.listUsers(ctx, false) }

// AllUsers returns the users with the removed ones (the tombstones, question 176; User.removed_ms set).
func (c *Client) AllUsers(ctx context.Context) ([]*apiv1.User, error) { return c.listUsers(ctx, true) }

func (c *Client) listUsers(ctx context.Context, removed bool) ([]*apiv1.User, error) {
	var out []*apiv1.User
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListUsers(ctx, connect.NewRequest(&apiv1.ListUsersRequest{IncludeRemoved: removed}))
		if err == nil {
			out = resp.Msg.GetUsers()
		}
		return err
	})
	return out, err
}

// Groups returns the groups of the network.
func (c *Client) Groups(ctx context.Context) ([]*apiv1.Group, error) {
	var out []*apiv1.Group
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListGroups(ctx, connect.NewRequest(&apiv1.ListGroupsRequest{}))
		if err == nil {
			out = resp.Msg.GetGroups()
		}
		return err
	})
	return out, err
}

// Policy returns the current policy text and its revision.
func (c *Client) Policy(ctx context.Context) (*apiv1.GetPolicyResponse, error) {
	var out *apiv1.GetPolicyResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.GetPolicy(ctx, connect.NewRequest(&apiv1.GetPolicyRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// DNSRecords returns the zone and the admin records of the overlay zone (plans/21).
func (c *Client) DNSRecords(ctx context.Context) (string, []*apiv1.DNSRecord, error) {
	var out *apiv1.ListDNSRecordsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListDNSRecords(ctx, connect.NewRequest(&apiv1.ListDNSRecordsRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out.GetZone(), out.GetRecords(), err
}

// Routes returns the routes and their gateways (plans/24).
func (c *Client) Routes(ctx context.Context) ([]*apiv1.Route, error) {
	var out []*apiv1.Route
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListRoutes(ctx, connect.NewRequest(&apiv1.ListRoutesRequest{}))
		if err == nil {
			out = resp.Msg.GetRoutes()
		}
		return err
	})
	return out, err
}

// ExitNodes returns the exit nodes and the offers (plans/24).
func (c *Client) ExitNodes(ctx context.Context) (*apiv1.ListExitNodesResponse, error) {
	var out *apiv1.ListExitNodesResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListExitNodes(ctx, connect.NewRequest(&apiv1.ListExitNodesRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// Settings returns the settings of all layers and, for a device (name; empty: none), its effective settings.
func (c *Client) Settings(ctx context.Context, device string) (*apiv1.ListSettingsResponse, error) {
	var out *apiv1.ListSettingsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListSettings(ctx, connect.NewRequest(&apiv1.ListSettingsRequest{Device: device}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// IssueUnmanaged asks the node for the certificate of an unmanaged device (plans/25), in the window of its
// authorization.
func (c *Client) IssueUnmanaged(ctx context.Context, device string) (*apiv1.IssueUnmanagedCertificateResponse, error) {
	var out *apiv1.IssueUnmanagedCertificateResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.IssueUnmanagedCertificate(ctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: device}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// Explain asks the node whether the host from can reach the host to with proto and port (plans/22).
func (c *Client) Explain(ctx context.Context, from, to, proto string, port uint32) (*apiv1.ExplainReachabilityResponse, error) {
	var out *apiv1.ExplainReachabilityResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ExplainReachability(ctx, connect.NewRequest(&apiv1.ExplainReachabilityRequest{From: from, To: to,
			Proto: proto, Port: port}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// Preview returns the review of the operations at the current revision, without a change (plans/22).
func (c *Client) Preview(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, error) {
	p, err := c.Prepare(ctx, ops...)
	if err != nil {
		return nil, err
	}
	return p.Effects, nil
}

// ProposeOps makes a change set of the operations and proposes it without an approval (plans/22). It returns the
// ID and the review.
func (c *Client) ProposeOps(ctx context.Context, origin string, ops ...*raftv1.Operation) (string, *apiv1.Effects, error) {
	p, err := c.Prepare(ctx, ops...)
	if err != nil {
		return "", nil, err
	}
	id, err := p.Propose(ctx, origin)
	return id, p.Effects, err
}

// Rebase proposes the operations of a change set in conflict (its base revision is old) again, at the current
// revision, with the same origin (plans/11: the author signs it again; plans/22). Only the author can do it. The
// author withdraws the old one first (a rejection; a cluster with a server node older than 0.40 refuses it, and the old
// one stays in conflict until it expires), then the new change set waits for the approval. It returns the new ID and
// the review.
func (c *Client) Rebase(ctx context.Context, id string) (string, *apiv1.Effects, error) {
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT {
		return "", nil, fmt.Errorf("admin: change set %s is %s, not in conflict", id,
			strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")))
	}
	d := Decode(g)
	user, err := c.User(ctx)
	if err != nil {
		return "", nil, err
	}
	if d.CS.GetAuthorUserId() != user {
		return "", nil, errors.New("admin: only the author can rebase a change set")
	}
	// S-189: a change set of a document is planned again from the file of the admin (the operations of a node are not
	// signed again without the document).
	if len(d.CS.GetDocumentHash()) > 0 {
		return "", nil, errors.New("admin: a change set of a document is not rebased: plan and propose the document again " +
			"(magrathea config propose -replace)")
	}
	// The old one first: withdrawn (best effort, see above). It counts in the limit of open proposals of the user
	// (S-302): at the limit, the new one fits only after it. It stays readable (rejected).
	_, _ = c.Decide(ctx, id, false)
	return c.ProposeOps(ctx, d.CS.GetOrigin(), d.CS.GetOperations()...)
}

// RiskName is the name of the risk class of the effects: low, medium, high or critical.
func RiskName(e *apiv1.Effects) string {
	return strings.ToLower(strings.TrimPrefix(e.GetRiskClass().String(), "RISK_CLASS_"))
}

// ReviewLines is the text of the review of a change set (plans/19): the risk class, then the effects, indented.
func ReviewLines(e *apiv1.Effects) []string {
	out := []string{"Review: risk " + RiskName(e)}
	if n := e.GetNeeds(); n != "" { // plan 50: the requirement of the class
		out = append(out, "  Needs: "+n)
	}
	if g := e.GetGuard(); g != "" { // S-228: more approvals do not apply it
		out = append(out, "  Only break-glass applies it: "+g)
	}
	for _, l := range e.GetReachabilityDiff() {
		out = append(out, "  "+l)
	}
	if h := e.GetChangedHosts(); len(h) > 0 {
		out = append(out, "  New configuration: "+strings.Join(h, ", "))
	}
	if c := e.GetNewCertificates(); len(c) > 0 {
		out = append(out, "  New certificate: "+strings.Join(c, ", "))
	}
	for _, w := range e.GetWarnings() {
		out = append(out, "  Warning: "+w)
	}
	return out
}

// Decoded is a change set of the API with its parsed body and approvals.
type Decoded struct {
	*apiv1.GetChangeSetResponse
	CS        *raftv1.ChangeSet
	Approvals []*raftv1.Approval
}

// Decode parses the change set and the approvals of g. Parts that do not parse stay empty.
func Decode(g *apiv1.GetChangeSetResponse) *Decoded {
	d := &Decoded{GetChangeSetResponse: g, CS: &raftv1.ChangeSet{}}
	_ = proto.Unmarshal(g.GetChangeSet().GetBody(), d.CS)
	for _, s := range g.GetApprovals() {
		ap := &raftv1.Approval{}
		if proto.Unmarshal(s.GetBody(), ap) == nil {
			d.Approvals = append(d.Approvals, ap)
		}
	}
	return d
}

// BodyHash is the SHA-256 of the body of the change set: the decision of a review signs only this body (S-92).
func (d *Decoded) BodyHash() []byte {
	h := sha256.Sum256(d.GetChangeSet().GetBody())
	return h[:]
}

// WaitsFor tells if a proposed change set waits for a decision of the user (the badge, question 80): the user did
// not decide yet. This includes the own proposals without the approval of the author (MCP, plans/22).
func (d *Decoded) WaitsFor(userID string) bool {
	if d.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		return false
	}
	for _, ap := range d.Approvals {
		if ap.GetUserId() == userID {
			return false
		}
	}
	return true
}

// NewDevice is the token of "add device" before the signature (plans/20, question 85).
type NewDevice struct {
	*Prepared
	Mode  string // auto for owners and admins, approval for other users
	token string
}

// PrepareAddDevice prepares a single-use token for the own user, valid for valid: the mode auto for owners and
// admins; approval for users without these roles (an admin approves the new device).
func (c *Client) PrepareAddDevice(ctx context.Context, valid time.Duration) (*NewDevice, error) {
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return nil, err
	}
	mode := "approval"
	switch {
	case slices.Contains(who.GetRoles(), "owner") || slices.Contains(who.GetRoles(), "admin"):
		mode = "auto"
	case who.GetRestrictedForUsers(): // release 0.17 (question 145): restricted until an approver promotes it
		mode = "auto-restricted"
	}
	value, err := joindesc.NewToken(rand.Reader)
	if err != nil {
		return nil, err
	}
	id, err := c.NewID(ids.Token)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256([]byte(value))
	p, err := c.Prepare(ctx, Op(&raftv1.CreateToken{Id: id, Hash: h[:], Kind: "user", UserId: who.GetUserId(),
		ApprovalMode: mode, MaxUses: 1, ExpiresMs: c.Now().Add(valid).UnixMilli(),
		ProofPubkey: joindesc.TokenProofKey(value).Public().Key}))
	if err != nil {
		return nil, err
	}
	return &NewDevice{Prepared: p, Mode: mode, token: value}, nil
}

// Create signs and submits the token, and returns its join text (MGJ1).
func (n *NewDevice) Create(ctx context.Context) (string, error) {
	if _, err := n.Submit(ctx); err != nil {
		return "", err
	}
	return n.c.JoinDescriptor(ctx, n.token)
}

// GroupUsersOp makes the operation that sets the user members of a group to logins (the complete list). The
// device members stay (SetGroupMembers replaces both lists). Plan 26.
func (c *Client) GroupUsersOp(ctx context.Context, group string, logins []string) (*raftv1.SetGroupMembers, error) {
	groups, err := c.Groups(ctx)
	if err != nil {
		return nil, err
	}
	var g *apiv1.Group
	for _, x := range groups {
		if x.GetName() == group {
			g = x
		}
	}
	if g == nil {
		return nil, fmt.Errorf("admin: no group %q", group)
	}
	op := &raftv1.SetGroupMembers{GroupId: g.GetId()}
	for _, login := range logins {
		id, err := c.UserID(ctx, login)
		if err != nil {
			return nil, err
		}
		op.UserIds = append(op.UserIds, id)
	}
	for _, name := range g.GetDevices() {
		d, err := c.Device(ctx, name)
		if err != nil {
			return nil, err
		}
		op.DeviceIds = append(op.DeviceIds, d.GetId())
	}
	return op, nil
}

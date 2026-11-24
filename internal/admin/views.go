package admin

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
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

// Users returns the users of the network.
func (c *Client) Users(ctx context.Context) ([]*apiv1.User, error) {
	var out []*apiv1.User
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListUsers(ctx, connect.NewRequest(&apiv1.ListUsersRequest{}))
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

// RiskName is the name of the risk class of the effects: low, medium, high or critical.
func RiskName(e *apiv1.Effects) string {
	return strings.ToLower(strings.TrimPrefix(e.GetRiskClass().String(), "RISK_CLASS_"))
}

// ReviewLines is the text of the review of a change set (plans/19): the risk class, then the effects, indented.
func ReviewLines(e *apiv1.Effects) []string {
	out := []string{"Review: risk " + RiskName(e)}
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

// WaitsFor tells if a proposed change set waits for a decision of the user (the badge, question 80): another user
// is the author, and the user did not decide yet.
func (d *Decoded) WaitsFor(userID string) bool {
	if d.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED || d.CS.GetAuthorUserId() == userID {
		return false
	}
	for _, ap := range d.Approvals {
		if ap.GetUserId() == userID {
			return false
		}
	}
	return true
}

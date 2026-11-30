package admin

// The access requests without a credential (release 0.22, plan 32 §5.2).

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// AccessRequests returns the access requests and the setting request_access.
func (c *Client) AccessRequests(ctx context.Context) (*apiv1.ListAccessRequestsResponse, error) {
	var resp *connect.Response[apiv1.ListAccessRequestsResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListAccessRequests(ctx, connect.NewRequest(&apiv1.ListAccessRequestsRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// AccessOwner is the owner of the device of an approved request: one of User (a login), NewUser (a new local user)
// or Profile (a name).
type AccessOwner struct {
	User, Profile string
	NewUser       *raftv1.CreateUser // without the ID: the client makes it
	Mode          string             // default auto
}

// AccessDecisionOp is DecideAccessRequest for the open request ref: its ID, or the device name of exactly one open
// request. owner nil: a denial.
func (c *Client) AccessDecisionOp(ctx context.Context, ref string, owner *AccessOwner) (*raftv1.DecideAccessRequest, error) {
	l, err := c.AccessRequests(ctx)
	if err != nil {
		return nil, err
	}
	var match []*apiv1.AccessRequest
	for _, r := range l.GetRequests() {
		if r.GetState() == "open" && (r.GetId() == ref || r.GetName() == ref) {
			match = append(match, r)
		}
	}
	switch len(match) {
	case 0:
		return nil, fmt.Errorf("admin: no open access request %q", ref)
	case 1:
	default:
		return nil, fmt.Errorf("admin: more than one open access request for %q: use the ID", ref)
	}
	op := &raftv1.DecideAccessRequest{RequestId: match[0].GetId()}
	if owner == nil {
		return op, nil
	}
	op.Approve, op.Mode = true, owner.Mode
	if op.Mode == "" {
		op.Mode = "auto"
	}
	if op.DeviceId, err = c.NewID(ids.Device); err != nil {
		return nil, err
	}
	switch {
	case owner.NewUser != nil:
		u := owner.NewUser
		op.NewUser = &raftv1.CreateUser{Login: u.GetLogin(), DisplayName: u.GetDisplayName(), Roles: u.GetRoles()}
		if op.NewUser.Id, err = c.NewID(ids.User); err != nil {
			return nil, err
		}
	case owner.User != "":
		if op.UserId, err = c.UserID(ctx, owner.User); err != nil {
			return nil, err
		}
	case owner.Profile != "":
		p, err := c.Profile(ctx, owner.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("admin: no profile %q", owner.Profile)
		}
		op.ProfileId = p.GetId()
	default:
		return nil, fmt.Errorf("admin: the approval needs an owner: a user, a new user or a profile")
	}
	return op, nil
}

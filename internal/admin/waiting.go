package admin

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// Waiting are the counts of the badge (plan 67 B7, question 586): the waiting devices (pending and quarantined) and
// the proposals that wait for a decision of the user.
type Waiting struct {
	Devices   int
	Proposals int
}

// Waiting gets the counts of the badge with one small call. A server node without the call (an older release, or
// the gate api/count-waiting is not open yet) answers Unimplemented; then the counts come from the lists of the
// devices and of the proposals, as before. userID is the user of the session (the fallback needs it).
func (c *Client) Waiting(ctx context.Context, userID string) (Waiting, error) {
	var resp *connect.Response[apiv1.CountWaitingResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.CountWaiting(ctx, connect.NewRequest(&apiv1.CountWaitingRequest{}))
		return err
	})
	switch {
	case err == nil:
		return Waiting{Devices: int(resp.Msg.GetWaitingDevices()), Proposals: int(resp.Msg.GetProposalsForYou())}, nil
	case connect.CodeOf(err) != connect.CodeUnimplemented && !errors.Is(err, ErrOlderServer):
		return Waiting{}, err
	}
	ds, err := c.Devices(ctx)
	if err != nil {
		return Waiting{}, err
	}
	cs, err := c.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
	if err != nil {
		return Waiting{}, err
	}
	return CountWaiting(ds, cs, userID), nil
}

// CountWaiting counts the badge from the lists (a frontend that has the lists already, and the fallback of Waiting).
func CountWaiting(devices []*apiv1.Device, changes []*apiv1.GetChangeSetResponse, userID string) Waiting {
	var w Waiting
	for _, d := range devices {
		if st := d.GetState(); st == apiv1.DeviceState_DEVICE_STATE_PENDING || st == apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
			w.Devices++
		}
	}
	for _, c := range changes {
		if Decode(c).WaitsFor(userID) {
			w.Proposals++
		}
	}
	return w
}

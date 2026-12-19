package admin

import (
	"context"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// Features returns the features of the node gate and the device features (plans/23, question 174).
func (c *Client) Features(ctx context.Context) (*apiv1.ListFeaturesResponse, error) {
	var out *apiv1.ListFeaturesResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListFeatures(ctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// featureEnabled reports whether the node gate has the feature (plans/23).
func (c *Client) featureEnabled(ctx context.Context, name string) (bool, error) {
	f, err := c.Features(ctx)
	if err != nil {
		return false, err
	}
	for _, x := range f.GetNodeFeatures() {
		if x.GetName() == name {
			return x.GetEnabled(), nil
		}
	}
	return false, nil
}

// SetDeviceFeatureSettings sets the quota (percent of the active devices) and the grace period of the device
// features (operation 50, high).
func (c *Client) SetDeviceFeatureSettings(ctx context.Context, quota int, grace time.Duration) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.SetDeviceFeatureSettings{QuotaPercent: uint32(quota), GraceMs: grace.Milliseconds()}))
}

// HoldDeviceFeature holds a device feature in its phase, or releases it (operation 51, high).
func (c *Client) HoldDeviceFeature(ctx context.Context, feature string, hold bool) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.HoldDeviceFeature{Feature: feature, Hold: hold}))
}

// EnableDeviceFeature enables a device feature at once, without the quota and the grace period (operation 52,
// critical).
func (c *Client) EnableDeviceFeature(ctx context.Context, feature string) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.EnableDeviceFeature{Feature: feature}))
}

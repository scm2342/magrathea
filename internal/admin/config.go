package admin

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// config calls the ConfigService (plan 43).
func (c *Client) config(ctx context.Context, fn func(apiv1connect.ConfigServiceClient) error) error {
	return c.call(ctx, func(h *http.Client, base string) error {
		return fn(apiv1connect.NewConfigServiceClient(h, base, serverOpts))
	})
}

// ExportDocument is the canonical network document of the current revision for the object types (empty: all).
func (c *Client) ExportDocument(ctx context.Context, types []string) (*apiv1.ExportResponse, error) {
	var out *apiv1.ExportResponse
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.Export(ctx, connect.NewRequest(&apiv1.ExportRequest{Types: types}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// PlanDocument is the difference between the document and the current revision, with the review (plan 43 §4.2).
func (c *Client) PlanDocument(ctx context.Context, document []byte) (*apiv1.PlanResponse, error) {
	var out *apiv1.PlanResponse
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.Plan(ctx, connect.NewRequest(&apiv1.PlanRequest{Document: document}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

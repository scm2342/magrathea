package admin

// The webhook of the network (release 0.33, plan 41 §2.3, ADR-0068, ADR-0070 P-06).

import (
	"context"
	"errors"
	neturl "net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/hookevent"
)

// MinWebhookSecret is the shortest secret of a webhook (bytes).
const MinWebhookSecret = 16

// WebhookOp is the operation that sets the webhook: the secret is sealed here, to the credential key of the network,
// so that only the credential nodes can read it (P-06). events: the kinds (any order), empty: all.
func (c *Client) WebhookOp(ctx context.Context, raw string, events []string, secret []byte) (*raftv1.Operation, error) {
	if len(secret) < MinWebhookSecret {
		return nil, errors.New("admin: the secret of the webhook needs at least 16 bytes")
	}
	events = slices.Clone(events)
	for i, e := range events {
		events[i] = strings.TrimSpace(e)
		if !slices.Contains(hookevent.Kinds, events[i]) {
			return nil, errors.New("admin: unknown event " + e + " (" + strings.Join(hookevent.Kinds, ", ") + ")")
		}
	}
	slices.Sort(events)
	events = slices.Compact(events)
	pub, err := c.credentialKey(ctx)
	if err != nil {
		return nil, err
	}
	sealed, err := credential.SealBytes(pub, secret)
	if err != nil {
		return nil, err
	}
	// S-72 (SR-2026-12-03): the state and the change set have only the origin; the full URL (the path of a chat
	// webhook is its credential) is sealed to the credential key, as the secret.
	u, err := neturl.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("admin: the webhook URL must be https://host[:port]/…")
	}
	sealedURL, err := credential.SealBytes(pub, []byte(raw))
	if err != nil {
		return nil, err
	}
	return Op(&raftv1.SetWebhook{Url: u.Scheme + "://" + u.Host, Events: events, SealedSecret: sealed,
		SealedUrl: sealedURL}), nil
}

// Webhook returns the webhook of the network (never the secret) and its waiting events.
func (c *Client) Webhook(ctx context.Context) (*apiv1.GetWebhookResponse, error) {
	var resp *connect.Response[apiv1.GetWebhookResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.GetWebhook(ctx, connect.NewRequest(&apiv1.GetWebhookRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

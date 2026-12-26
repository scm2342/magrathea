package agent

// The network access of this device (plan 68 §4.5, §4.6, ADR-0099): the confirmation limit from the renewal, the
// behaviour after a refusal by the limits, RenewNow after a login, and the mark of the client setting
// connection.end_session.

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// RenewNow renews at once after a login on this device (plan 68 §4.6).
func (l *localService) RenewNow(ctx context.Context, _ *connect.Request[localv1.RenewNowRequest]) (*connect.Response[localv1.RenewNowResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not yet"))
}

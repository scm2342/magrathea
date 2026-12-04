package gui

import (
	"context"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// AdminBackend is the Backend of the GUI for the client library (plan 46 §3.2: one adapter for magrathea gui, the
// tray, magrathea login -webauthn and the Android app). A login replaces the old session (as for the TUI).
func AdminBackend(c *admin.Client) Backend { return adminBackend{c} }

type adminBackend struct{ *admin.Client }

func (b adminBackend) Login(ctx context.Context, login, password, code, recovery string) error {
	b.Session = nil
	return b.Client.Login(ctx, login, password, code, recovery)
}

// WhoAmI: when the node refuses the session (for example after `magrathea logout` in a terminal, or an expired
// session), the GUI drops it and asks again without it: the login page then has the login of the owner.
func (b adminBackend) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	who, err := b.Client.WhoAmI(ctx)
	if connect.CodeOf(err) == connect.CodeUnauthenticated && b.Session != nil {
		b.Session = nil
		return b.Client.WhoAmI(ctx)
	}
	return who, err
}

func (b adminBackend) LoginWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	b.Session = nil
	return b.Client.LoginWebAuthn(ctx, challenge, response)
}

func (b adminBackend) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string,
	func(context.Context) (string, error), error) {
	nd, err := b.Client.PrepareAddDevice(ctx, valid)
	if err != nil {
		return nil, "", nil, err
	}
	return nd.Effects, nd.Mode, nd.Create, nil
}

func (b adminBackend) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error) {
	p, err := b.Client.Prepare(ctx, ops...)
	if err != nil {
		return nil, nil, err
	}
	return p.Effects, adminPrepared{p}, nil
}

// adminPrepared is an admin.Prepared that can also wait for a passkey assertion (PasskeyPending, F21).
type adminPrepared struct{ *admin.Prepared }

func (p adminPrepared) Begin(ctx context.Context) (Asserted, error) { return p.Prepared.Begin(ctx) }

func (b adminBackend) PrepareDecision(ctx context.Context, id string, reviewed []byte, approve bool) (Decision, error) {
	return b.Client.PrepareDecision(ctx, id, reviewed, approve)
}

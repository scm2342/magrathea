package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credkey"
	"github.com/scm2342/magrathea/internal/manifest"
)

// CredentialKey returns the credential key of the network for the frontend of osUser (ADR-0078, S-157): the key of
// a statement of the voters that this agent checked against its manifest (more than half of the voters, at most
// credkey.MaxAge old). A statement for a newer manifest: the agent checks the newer manifests first (in memory; the
// loop of the agent stores them). Without a valid statement there is no key: the frontends do not send secrets.
func (a *Agent) CredentialKey(ctx context.Context, osUser string) (*[32]byte, error) {
	// A new network, or a new key: the voters sign the first statement some seconds later.
	deadline := a.opt.Now().Add(credentialKeyWait)
	for {
		key, err := a.credentialKey(ctx, osUser)
		if !errors.Is(err, credkey.ErrNoStatement) || !a.opt.Now().Before(deadline) {
			return key, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(2 * time.Second):
		}
	}
}

// credentialKeyWait is the time in which CredentialKey waits for a first statement of the voters.
var credentialKeyWait = 30 * time.Second

func (a *Agent) credentialKey(ctx context.Context, osUser string) (*[32]byte, error) {
	var resp *apiv1.GetCredentialKeyResponse
	if err := a.CallAs(ctx, osUser, "", func(h *http.Client, base string) error {
		r, err := apiv1connect.NewAuthServiceClient(h, base).GetCredentialKey(ctx,
			connect.NewRequest(&apiv1.GetCredentialKeyRequest{}))
		if err == nil {
			resp = r.Msg
		}
		return err
	}); err != nil {
		return nil, err
	}
	st := resp.GetStatement()
	if st == nil || len(st.GetBody()) == 0 {
		return nil, credkey.ErrNoStatement
	}
	a.mu.RLock()
	chain := a.chain
	a.mu.RUnlock()
	if chain == nil || a.state == nil {
		return nil, errors.New("agent: the device did not join")
	}
	fp, err := hex.DecodeString(a.state.Fingerprint)
	if err != nil {
		return nil, err
	}
	m := chain.Current()
	if v := credkey.Version(st); v > m.GetVersion() {
		if m, err = a.newerManifest(ctx, osUser, chain, fp, v); err != nil {
			return nil, err
		}
	}
	return a.verifyCredentialStatement(st, fp, m)
}

// verifyCredentialStatement checks a statement at the local time (S-168): not with the clock offset of the signed
// requests, which the header Date of the node that gives the statement sets.
func (a *Agent) verifyCredentialStatement(st *signv1.Signed, fp []byte, m *signv1.Manifest) (*[32]byte, error) {
	return credkey.Verify(st, fp, m, a.opt.Now())
}

// newerManifest returns the manifest of version v after the chain: the newer manifests of a node, verified on a copy
// of the chain.
func (a *Agent) newerManifest(ctx context.Context, osUser string, chain *manifest.Chain, fp []byte, v uint64) (*signv1.Manifest, error) {
	var ms []*signv1.Signed
	if err := a.CallAs(ctx, osUser, "", func(h *http.Client, base string) error {
		r, err := apiv1connect.NewEnrollServiceClient(h, base).GetNetworkManifests(ctx,
			connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		if err == nil {
			ms = r.Msg.GetManifests()
		}
		return err
	}); err != nil {
		return nil, err
	}
	all := chain.Signed(0)
	cp, err := manifest.New(all[0], fp)
	if err != nil {
		return nil, err
	}
	for _, s := range all[1:] {
		if err := cp.Append(s); err != nil {
			return nil, err
		}
	}
	for _, s := range ms {
		if cp.Current().GetVersion() >= v {
			break
		}
		if _, err := cp.CheckNext(s); err != nil {
			if errors.Is(err, manifest.ErrSequence) {
				continue // an older manifest
			}
			return nil, err
		}
		if err := cp.Append(s); err != nil {
			return nil, err
		}
	}
	if cp.Current().GetVersion() != v {
		return nil, fmt.Errorf("%w (%d, the newest verified manifest: %d)", credkey.ErrOtherVersion, v,
			cp.Current().GetVersion())
	}
	return cp.Current(), nil
}

// GetCredentialKey is CredentialKey for a frontend on the agent socket.
func (l *localService) GetCredentialKey(ctx context.Context, _ *connect.Request[localv1.GetCredentialKeyRequest]) (*connect.Response[localv1.GetCredentialKeyResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	key, err := l.a.CredentialKey(ctx, p)
	if err != nil {
		if errors.Is(err, credkey.ErrNoStatement) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(&localv1.GetCredentialKeyResponse{PublicKey: key[:]}), nil
}

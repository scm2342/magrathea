package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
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
// secrets are the references of the secrets that the caller gives (-secret).
func (c *Client) PlanDocument(ctx context.Context, document []byte, secrets ...string) (*apiv1.PlanResponse, error) {
	var out *apiv1.PlanResponse
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.Plan(ctx, connect.NewRequest(&apiv1.PlanRequest{Document: document, Secrets: secrets}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	// S-189 (SR-2026-12-09): the client signs only the plan of this document, not one that a node gives.
	if err := checkPlan(document, out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkPlan checks that the plan is the plan of the document: the canonical form, its SHA-256 and its object types
// from the file of the caller. The state machine then checks that the state after the operations is this document
// (plan 43 §8.3), so a node can not give other operations either.
func checkPlan(document []byte, plan *apiv1.PlanResponse) error {
	d, err := netdoc.Parse(document)
	if err != nil {
		return fmt.Errorf("admin: the document: %w", err)
	}
	canon, err := netdoc.Write(d)
	if err != nil {
		return err
	}
	var types []string
	for _, t := range netdoc.Types {
		if d.Has(t) {
			types = append(types, t)
		}
	}
	h := sha256.Sum256(canon)
	if !bytes.Equal(plan.GetDocument(), canon) || !bytes.Equal(plan.GetDocumentHash(), h[:]) ||
		!slices.Equal(plan.GetTypes(), types) {
		return errors.New("admin: the answer of the server node is not the plan of the document (another document, " +
			"hash or types): try another server node, and tell an admin")
	}
	return nil
}

// SealIdpSecrets puts the new client secrets of the plan into its PutIdp operations (plan 43 §3.4, -secret): each
// value is sealed to the credential key on this machine, as `admin idp put` does. secrets: the reference → the value.
func (c *Client) SealIdpSecrets(ctx context.Context, plan *apiv1.PlanResponse, secrets map[string]string) error {
	if len(secrets) == 0 {
		return nil
	}
	used := map[string]bool{}
	var pub *[32]byte
	for _, op := range plan.GetOperations() {
		p := op.GetPutIdp()
		for _, cl := range p.GetClients() {
			ref := netdoc.SecretPath(p.GetName(), cl.GetKind())
			value, ok := secrets[ref]
			if !ok || cl.GetKeepSealed() || cl.GetAuth() != "secret" {
				continue
			}
			if pub == nil {
				var err error
				if pub, err = c.credentialKey(ctx); err != nil {
					return err
				}
			}
			sealed, err := credential.Seal(pub, &raftv1.CredentialSecret{Version: 1,
				UserId: credential.IdpSecretUser(p.GetId()), CredentialId: cl.GetKind(),
				Secret: &raftv1.CredentialSecret_IdpClientSecret{IdpClientSecret: value}})
			if err != nil {
				return err
			}
			cl.SealedSecret, used[ref] = sealed, true
		}
	}
	for ref := range secrets {
		if !used[ref] {
			return fmt.Errorf("admin: the secret %s is not a client secret of the document (auth: secret)", ref)
		}
	}
	return nil
}

// ProposeDocument signs the change set of a plan with its document and proposes it (plan 43 §4.2): origin
// "config: <commit>"; replace withdraws the older open document proposals of the author. It waits for the approval
// of its author (an approval with the step-up for this change set, F31), unless it is applied at once.
func (c *Client) ProposeDocument(ctx context.Context, plan *apiv1.PlanResponse, origin string, replace bool) (*apiv1.ProposeResponse, error) {
	var user string
	if c.proposerID == "" { // a proposer is the author itself (plan 43 §6)
		var err error
		if user, err = c.User(ctx); err != nil {
			return nil, err
		}
	}
	id, err := c.NewID(ids.ChangeSet)
	if err != nil {
		return nil, err
	}
	now := c.Now()
	cs, err := c.dev.Sign(ctx, sign.PurposeChangeSet, &raftv1.ChangeSet{Version: 1, Id: id, NetworkId: c.networkID,
		BaseRevision: plan.GetBaseRevision(), Operations: plan.GetOperations(), AuthorUserId: user,
		ProposerId: c.proposerID, CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(ProposalLifetime).UnixMilli(),
		Origin: origin, DocumentHash: plan.GetDocumentHash(), DocumentTypes: plan.GetTypes()}, c.Session)
	if err != nil {
		return nil, err
	}
	var out *apiv1.ProposeResponse
	err = c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.Propose(ctx, connect.NewRequest(&apiv1.ProposeRequest{ChangeSet: cs, Document: plan.GetDocument(),
			Replace: replace}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// ConfigStatus is the last document of each object type and the drift since it (plan 43 §5.2).
func (c *Client) ConfigStatus(ctx context.Context) (*apiv1.StatusResponse, error) {
	var out *apiv1.StatusResponse
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.Status(ctx, connect.NewRequest(&apiv1.StatusRequest{}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

package admin

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nodejoin"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Nodes returns the server nodes with their Raft membership (plans/23).
func (c *Client) Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error) {
	var out *apiv1.ListNodesResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListNodes(ctx, connect.NewRequest(&apiv1.ListNodesRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// AddNode adds the server node of the request text (MGN1:…) with the role (voter or nonvoter) (plans/23,
// question 95). The next manifest with the node is signed by the offline root (root; necessary when the network
// has one), else by the single voter. The change set is critical (step-up, four-eyes). It returns the revision.
func (c *Client) AddNode(ctx context.Context, requestText, role string, root ed25519.PrivateKey) (uint64, error) {
	signedReq, req, err := nodejoin.Parse(requestText)
	if err != nil {
		return 0, err
	}
	var ms []*signv1.Signed
	if err := c.call(ctx, func(h *http.Client, base string) error {
		resp, err := apiv1connect.NewEnrollServiceClient(h, base).GetNetworkManifests(ctx,
			connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		if err == nil {
			ms = resp.Msg.GetManifests()
		}
		return err
	}); err != nil {
		return 0, err
	}
	if len(ms) == 0 {
		return 0, errors.New("admin: no manifest")
	}
	chain, err := manifest.New(ms[0], manifest.Fingerprint(ms[0]))
	if err != nil {
		return 0, err
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return 0, err
		}
	}
	r := signv1.ManifestNode_ROLE_VOTER
	if role == "nonvoter" {
		r = signv1.ManifestNode_ROLE_NONVOTER
	} else if role != "voter" {
		return 0, fmt.Errorf("admin: role %q (voter or nonvoter)", role)
	}
	next := proto.Clone(chain.Current()).(*signv1.Manifest)
	next.Nodes = append(next.Nodes, &signv1.ManifestNode{Id: req.GetNodeId(), Name: req.GetName(), Role: r,
		ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(), CaCertificate: req.GetCaCertificate(),
		Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints()})
	body, err := chain.Next(next)
	if err != nil {
		return 0, err
	}
	var signedM *signv1.Signed
	switch {
	case len(chain.Current().GetRootPubkey()) > 0 && root == nil:
		return 0, errors.New("admin: the network has an offline root: give its key (-root-key) to sign the manifest with the new node")
	case root != nil:
		if signedM, err = sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(root)); err != nil {
			return 0, err
		}
	default:
		if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			resp, err := s.SignNodeManifest(ctx, connect.NewRequest(&apiv1.SignNodeManifestRequest{Body: body}))
			if err == nil {
				signedM = resp.Msg.GetManifest()
			}
			return err
		}); err != nil {
			return 0, err
		}
	}
	return c.Submit(ctx, Op(&raftv1.AddNode{Request: signedReq, Role: role, Manifest: signedM}))
}

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// scimEnv is a network with an IdP and a SCIM token.
type scimEnv struct {
	*env
	owner *agent
	idp   string
	token string
}

func newScimEnv(t *testing.T) *scimEnv {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	if err := e.srv.ReportVersion(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	idp := mustID(ids.Idp)
	token := "mgscim_test-token"
	sum := sha256.Sum256([]byte(token))
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "oid",
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}}}), op(&raftv1.SetScimToken{IdpId: idp, TokenHash: sum[:]})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	return &scimEnv{env: e, owner: owner, idp: idp, token: token}
}

// scim sends a SCIM request as the edge relays it.
func (e *scimEnv) scim(method, path, body string) *edgev1.RelayAnswer {
	return e.srv.edgeScim(context.Background(), &edgev1.RelayRequest{Id: mustID(ids.Access), Kind: "scim", Method: method,
		Path: "/n/home/scim/v2" + path, ContentType: "application/scim+json", Body: []byte(body), Bearer: e.token})
}

// TestScimToken (release 0.23, plan 32 §13.1): the bundle has the hash of the token; the node refuses another token.
func TestScimTokenNode(t *testing.T) {
	e := newScimEnv(t)
	raw, err := e.srv.edgeBundle(context.Background(), edgeAttachment{network: "home"})
	if err != nil {
		t.Fatal(err)
	}
	signed, b := &signv1.Signed{}, &edgev1.Bundle{}
	if err := proto.Unmarshal(raw, signed); err != nil || proto.Unmarshal(signed.GetBody(), b) != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(e.token))
	if len(b.GetScimTokenHashes()) != 1 || !bytes.Equal(b.GetScimTokenHashes()[0], sum[:]) {
		t.Errorf("the hashes of the bundle: %x", b.GetScimTokenHashes())
	}
	e.token = "mgscim_other"
	if a := e.scim(http.MethodGet, "/Users", ""); a.GetStatus() != http.StatusUnauthorized {
		t.Errorf("another token: %d %s", a.GetStatus(), a.GetBody())
	}
}

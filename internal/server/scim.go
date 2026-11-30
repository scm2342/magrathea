package server

// SCIM 2.0 through the edge (release 0.23, plan 32 §6, §13): the token of an IdP, the resources.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strconv"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

const scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"

// scimError is an answer with the SCIM error schema (RFC 7644 §3.12).
func scimError(status int, scimType, detail string) *edgev1.RelayAnswer {
	e := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		e["scimType"] = scimType
	}
	body, _ := json.Marshal(e)
	return &edgev1.RelayAnswer{Status: uint32(status), ContentType: "application/scim+json", Body: body}
}

// edgeScim answers a SCIM request of the edge: the node checks the token again and finds its IdP.
func (s *Server) edgeScim(ctx context.Context, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	sum := sha256.Sum256([]byte(r.GetBearer()))
	idp, err := fsm.ScimTokenIdp(ctx, s.cfg.State, sum[:])
	if err != nil {
		s.log.Warn("scim: the token", "error", err)
		return scimError(http.StatusInternalServerError, "", "the node can not check the token")
	}
	if r.GetBearer() == "" || idp == "" {
		return scimError(http.StatusUnauthorized, "", "unknown token")
	}
	return scimError(http.StatusNotImplemented, "", "the SCIM resources come in a later step of release 0.23")
}

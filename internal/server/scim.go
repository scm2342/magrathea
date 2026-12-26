package server

// SCIM 2.0 through the edge (release 0.23, plan 32 §6, §13.1): the token of an IdP, the resources Users and Groups
// (the subset of RFC 7643 and RFC 7644 that Entra ID and Okta use), and the changes as node command 47 ApplyScim.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
)

const (
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimType        = "application/scim+json"
	scimMaxCount    = 100
)

const (
	auditScim          = "scim.change"
	auditAlertScimMass = "alert.scim_mass"
)

// scimError is an answer with the SCIM error schema (RFC 7644 §3.12).
func scimError(status int, kind, detail string) *edgev1.RelayAnswer {
	e := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
	if kind != "" {
		e["scimType"] = kind
	}
	body, _ := json.Marshal(e)
	return &edgev1.RelayAnswer{Status: uint32(status), ContentType: scimType, Body: body}
}

func scimJSON(status int, v any) *edgev1.RelayAnswer {
	body, err := json.Marshal(v)
	if err != nil {
		return scimError(http.StatusInternalServerError, "", "the answer")
	}
	return &edgev1.RelayAnswer{Status: uint32(status), ContentType: scimType, Body: body}
}

// scimReq is one SCIM request of an IdP.
type scimReq struct {
	s      *Server
	ctx    context.Context
	r      *edgev1.RelayRequest
	idp    string
	idpKey string // the name of the IdP (the audit actor scim:<name>)
	base   string // the URL of the resources (meta.location), from the edge attachment
}

// edgeScim answers a SCIM request of the edge: the node checks the token again and finds its IdP.
func (s *Server) edgeScim(ctx context.Context, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	// S-06: the edge sends only the SHA-256 of the token; a request with the token itself (an edge of 0.23.0) is
	// refused (question 230: update the edge first).
	if r.GetBearer() != "" {
		s.log.Warn("scim: the edge sent the token itself (an edge before release 0.23.1): update the edge")
		return scimError(http.StatusBadGateway, "", "the edge is older than the node (update the edge)")
	}
	if len(r.GetBearerHash()) != sha256.Size {
		return scimError(http.StatusUnauthorized, "", "unknown token")
	}
	idp, err := fsm.ScimTokenIdp(ctx, s.cfg.State, r.GetBearerHash())
	if err != nil {
		s.log.Warn("scim: the token", "error", err)
		return scimError(http.StatusInternalServerError, "", "the node can not check the token")
	}
	if idp == "" {
		return scimError(http.StatusUnauthorized, "", "unknown token")
	}
	q := &scimReq{s: s, ctx: ctx, r: r, idp: idp}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT name FROM idps WHERE id = ?`, idp).Scan(&q.idpKey); err != nil {
		return scimError(http.StatusInternalServerError, "", "the IdP")
	}
	var public string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT public_url FROM edge_attachments ORDER BY created_ms LIMIT 1`).
		Scan(&public); err == nil {
		q.base = public + "/scim/v2"
	}
	return q.route()
}

// route finds the resource in the path (the base of the edge can have any prefix).
func (q *scimReq) route() *edgev1.RelayAnswer {
	parts := strings.Split(strings.Trim(q.r.GetPath(), "/"), "/")
	for i, p := range parts {
		id := ""
		if i+1 < len(parts) {
			id = parts[i+1]
		}
		if i+2 < len(parts) {
			continue
		}
		switch p {
		case "ServiceProviderConfig":
			return q.serviceProviderConfig()
		case "ResourceTypes":
			return q.resourceTypes()
		case "Schemas":
			return q.schemas()
		case "Users":
			return q.users(id)
		case "Groups":
			return q.groups(id)
		}
	}
	return scimError(http.StatusNotFound, "", "no such resource")
}

func (q *scimReq) meta(kind, id string, created, updated int64) map[string]any {
	m := map[string]any{"resourceType": kind, "created": time.UnixMilli(created).UTC().Format(time.RFC3339),
		"lastModified": time.UnixMilli(updated).UTC().Format(time.RFC3339)}
	if q.base != "" {
		m["location"] = q.base + "/" + kind + "s/" + id
	}
	return m
}

func (q *scimReq) serviceProviderConfig() *edgev1.RelayAnswer {
	return scimJSON(http.StatusOK, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://github.com/scm2342/magrathea/blob/main/doc/admin/users.md",
		"patch":            map[string]bool{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": scimMaxCount},
		"changePassword":   map[string]bool{"supported": false},
		"sort":             map[string]bool{"supported": false},
		"etag":             map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token",
			"description": "The SCIM token of the IdP (magrathea admin idp scim-token)"}},
	})
}

func (q *scimReq) resourceTypes() *edgev1.RelayAnswer {
	rt := func(name, schema string) map[string]any {
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": name,
			"name": name, "endpoint": "/" + name + "s", "schema": schema}
	}
	return scimList([]any{rt("User", scimUserSchema), rt("Group", scimGroupSchema)}, 2, 1)
}

func (q *scimReq) schemas() *edgev1.RelayAnswer {
	attr := func(name, typ string, multi bool) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": multi, "required": false,
			"mutability": "readWrite", "returned": "default", "uniqueness": "none"}
	}
	user := map[string]any{"id": scimUserSchema, "name": "User", "attributes": []any{attr("userName", "string", false),
		attr("displayName", "string", false), attr("active", "boolean", false), attr("emails", "complex", true),
		attr("externalId", "string", false)}}
	group := map[string]any{"id": scimGroupSchema, "name": "Group", "attributes": []any{attr("displayName", "string", false),
		attr("members", "complex", true), attr("externalId", "string", false)}}
	return scimList([]any{user, group}, 2, 1)
}

func scimList(resources []any, total, start int) *edgev1.RelayAnswer {
	if resources == nil {
		resources = []any{}
	}
	return scimJSON(http.StatusOK, map[string]any{"schemas": []string{scimListSchema}, "totalResults": total,
		"startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
}

// filterRE is the filter of the list: one attribute, eq, a string (what Entra ID and Okta send).
var filterRE = regexp.MustCompile(`^\s*([A-Za-z.]+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

// listParams returns the filter (attribute, value) and the page of a list request.
func (q *scimReq) listParams() (attr, value string, start, count int, bad *edgev1.RelayAnswer) {
	v, err := url.ParseQuery(q.r.GetQuery())
	if err != nil {
		return "", "", 0, 0, scimError(http.StatusBadRequest, "invalidSyntax", "the query")
	}
	start, count = 1, scimMaxCount
	if s := v.Get("startIndex"); s != "" {
		if start, err = strconv.Atoi(s); err != nil || start < 1 {
			start = 1
		}
	}
	if s := v.Get("count"); s != "" {
		if count, err = strconv.Atoi(s); err != nil || count < 0 || count > scimMaxCount {
			count = scimMaxCount
		}
	}
	if f := v.Get("filter"); f != "" {
		m := filterRE.FindStringSubmatch(f)
		if m == nil {
			return "", "", 0, 0, scimError(http.StatusBadRequest, "invalidFilter", "only: <attribute> eq \"<value>\"")
		}
		attr, value = m[1], strings.ReplaceAll(strings.ReplaceAll(m[2], `\"`, `"`), `\\`, `\`)
	}
	return attr, value, start, count, nil
}

// scimUsers are the users whose memberships a SCIM change can change (S-559): the user of a user request; the members
// of the group before the request and each member that the request names (a rename changes the value of all members).
func (q *scimReq) scimUsers(o *raftv1.ApplyScim) []string {
	if u := o.GetUser(); u != nil {
		return []string{u.GetUserId()}
	}
	g := o.GetGroup()
	if g == nil {
		return []string{}
	}
	members, err := column(q.ctx, q.s.cfg.State, `SELECT user_id FROM scim_members WHERE group_id = ?`, g.GetGroupId())
	if err != nil {
		q.s.log.Warn("the members of a SCIM group", "error", err)
		return nil // all devices of the network
	}
	users := append([]string{}, members...)
	users = append(users, g.GetMembers()...)
	users = append(users, g.GetAddMembers()...)
	users = append(users, g.GetRemoveMembers()...)
	for _, op := range g.GetMemberOps() {
		users = append(users, op.GetMembers()...)
	}
	slices.Sort(users)
	return slices.Compact(users)
}

// apply applies one change as node command 47. A request ID that was applied already is a success.
func (q *scimReq) apply(o *raftv1.ApplyScim) error {
	o.IdpId, o.RequestId, o.TimeMs = q.idp, q.r.GetId(), q.s.cfg.Now().UnixMilli()
	entry, err := nodeCommand(q.s.signer, q.s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_APPLY_SCIM, o)
	if err == nil {
		// Plan 68 §4.1: a change of SCIM can change many memberships; S-559: only of the users that it can affect.
		users := q.scimUsers(o)
		before := q.s.limitsBefore(q.ctx, users)
		if err = q.s.apply(q.ctx, entry); err == nil {
			q.s.limitsLonger(q.ctx, "scim:"+q.idpKey, "scim", users, before)
		}
	}
	if err != nil && strings.Contains(err.Error(), fsm.ErrScimDuplicate) {
		return nil
	}
	if err == nil {
		q.s.audit(q.ctx, "scim:"+q.idpKey, auditScim, q.r.GetId(), map[string]any{"method": q.r.GetMethod(),
			"path": q.r.GetPath()})
		if u := o.GetUser(); u != nil && u.GetSetActive() && !u.GetActive() {
			q.alertHeld(u.GetUserId())
		}
	}
	return err
}

// alertHeld makes the alert of the mass brake when the deactivation of the user is held (question 192).
func (q *scimReq) alertHeld(userID string) {
	held, err := fsm.ScimHeld(q.ctx, q.s.cfg.State, q.idp)
	if err != nil || !slices.Contains(held, userID) {
		return
	}
	q.s.log.Warn("alert: the SCIM mass brake holds deactivations; a human decides (magrathea admin idp scim-held)",
		"idp", q.idpKey, "held", len(held))
	q.s.metrics.alerts.WithLabelValues("scim_mass").Inc()
	q.s.audit(q.ctx, "scim:"+q.idpKey, auditAlertScimMass, userID, map[string]any{"held": len(held)})
}

// applyError maps a refusal of the state machine to a SCIM error.
func applyError(err error) *edgev1.RelayAnswer {
	switch msg := err.Error(); {
	case connect.CodeOf(err) == connect.CodeUnavailable:
		return scimError(http.StatusServiceUnavailable, "", "the cluster can not accept the change now")
	case strings.Contains(msg, "uniqueness") || strings.Contains(msg, "belongs to user"):
		return scimError(http.StatusConflict, "uniqueness", msg)
	case strings.Contains(msg, "no SCIM user") || strings.Contains(msg, "no SCIM group"):
		return scimError(http.StatusNotFound, "", msg)
	default:
		return scimError(http.StatusBadRequest, "invalidValue", msg)
	}
}

// ----- Users

type scimUser struct {
	id, externalID, userName, login, displayName, email string
	active                                              bool
	created, updated                                    int64
}

const (
	scimUserCols = `SELECT u.id, coalesce(u.idp_key, ''), s.user_name, u.login, u.display_name, coalesce(u.email, ''),
	s.active, s.created_ms, s.updated_ms`
	scimUserFrom = ` FROM scim_users s JOIN users u ON u.id = s.user_id WHERE s.idp_id = ? AND u.deleted_ms IS NULL`
)

// scimPage is the SQL of a page of a list (S-13, release 0.26): start is 1-based; count 0 is an empty page.
func scimPage(start, count int) string {
	return fmt.Sprintf(` LIMIT %d OFFSET %d`, count, start-1)
}

// scimCount counts the rows of a list in SQL (S-13).
func (q *scimReq) scimCount(from, where string, args ...any) (int, error) {
	var n int
	err := q.s.cfg.State.QueryRowContext(q.ctx, `SELECT count(*)`+from+where, append([]any{q.idp}, args...)...).Scan(&n)
	return n, err
}

func (q *scimReq) loadUsers(where string, args ...any) ([]scimUser, error) {
	return q.loadUsersPage(where, "", args...)
}

func (q *scimReq) loadUsersPage(where, page string, args ...any) ([]scimUser, error) {
	rows, err := q.s.cfg.State.QueryContext(q.ctx, scimUserCols+scimUserFrom+where+` ORDER BY s.created_ms, u.id`+page,
		append([]any{q.idp}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scimUser
	for rows.Next() {
		var u scimUser
		if err := rows.Scan(&u.id, &u.externalID, &u.userName, &u.login, &u.displayName, &u.email, &u.active, &u.created,
			&u.updated); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (q *scimReq) userJSON(u scimUser) map[string]any {
	m := map[string]any{"schemas": []string{scimUserSchema}, "id": u.id, "externalId": u.externalID,
		"userName": u.userName, "displayName": u.displayName, "name": map[string]string{"formatted": u.displayName},
		"active": u.active, "meta": q.meta("User", u.id, u.created, u.updated),
		"urn:magrathea:params:scim:login": u.login}
	if u.email != "" {
		m["emails"] = []map[string]any{{"value": u.email, "type": "work", "primary": true}}
	}
	return m
}

func (q *scimReq) oneUser(id string) (*scimUser, error) {
	l, err := q.loadUsers(` AND u.id = ?`, id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

func (q *scimReq) users(id string) *edgev1.RelayAnswer {
	switch m := q.r.GetMethod(); {
	case id == "" && m == http.MethodGet:
		attr, value, start, count, bad := q.listParams()
		if bad != nil {
			return bad
		}
		var where string
		var args []any
		switch strings.ToLower(attr) {
		case "":
		case "username":
			where, args = ` AND lower(s.user_name) = lower(?)`, []any{value}
		case "externalid":
			where, args = ` AND u.idp_key = ?`, []any{value}
		case "id":
			where, args = ` AND u.id = ?`, []any{value}
		default:
			return scimError(http.StatusBadRequest, "invalidFilter", "the filter attribute "+attr)
		}
		total, err := q.scimCount(scimUserFrom, where, args...)
		if err != nil {
			return scimError(http.StatusInternalServerError, "", "the users")
		}
		l, err := q.loadUsersPage(where, scimPage(start, count), args...)
		if err != nil {
			return scimError(http.StatusInternalServerError, "", "the users")
		}
		var page []any
		for _, u := range l {
			page = append(page, q.userJSON(u))
		}
		return scimList(page, total, start)
	case id == "" && m == http.MethodPost:
		return q.createUser()
	case id == "":
		return scimError(http.StatusMethodNotAllowed, "", "the method")
	}
	u, err := q.oneUser(id)
	if err != nil {
		return scimError(http.StatusInternalServerError, "", "the user")
	}
	if u == nil {
		return scimError(http.StatusNotFound, "", "no user "+id)
	}
	c := &raftv1.ScimUserChange{UserId: id}
	switch q.r.GetMethod() {
	case http.MethodGet:
		return scimJSON(http.StatusOK, q.userJSON(*u))
	case http.MethodDelete: // no removal: a deactivation (plan 32 §13.1)
		c.SetActive, c.Active = true, false
		if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_User{User: c}}); err != nil {
			return applyError(err)
		}
		return &edgev1.RelayAnswer{Status: http.StatusNoContent}
	case http.MethodPut:
		in, bad := q.userBody()
		if bad != nil {
			return bad
		}
		active, set, bad := in.active()
		if bad != nil {
			return bad
		}
		c.SetProfile, c.DisplayName, c.Email, c.UserName = true, in.displayName(), in.email(), in.UserName
		c.SetActive, c.Active = set, active // an omitted active is unchanged
	case http.MethodPatch:
		if bad := q.patchUser(u, c); bad != nil {
			return bad
		}
	default:
		return scimError(http.StatusMethodNotAllowed, "", "the method")
	}
	if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_User{User: c}}); err != nil {
		return applyError(err)
	}
	if u, err = q.oneUser(id); err != nil || u == nil {
		return scimError(http.StatusInternalServerError, "", "the user")
	}
	return scimJSON(http.StatusOK, q.userJSON(*u))
}

// userIn is the body of a user.
type userIn struct {
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Name        struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Primary any    `json:"primary"`
	} `json:"emails"`
	Active any `json:"active"`
}

func (u *userIn) displayName() string {
	switch {
	case u.DisplayName != "":
		return u.DisplayName
	case u.Name.Formatted != "":
		return u.Name.Formatted
	}
	return strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
}

func (u *userIn) email() string {
	for _, e := range u.Emails {
		if b, ok := scimBool(e.Primary); ok && b {
			return e.Value
		}
	}
	if len(u.Emails) > 0 {
		return u.Emails[0].Value
	}
	return ""
}

// active reads the attribute active (S-04): set false when the body omits it; a value that is not a boolean (or
// the string form of Entra ID) is HTTP 400.
func (u *userIn) active() (value, set bool, bad *edgev1.RelayAnswer) {
	if u.Active == nil {
		return false, false, nil
	}
	b, ok := scimBool(u.Active)
	if !ok {
		return false, false, scimError(http.StatusBadRequest, "invalidValue", "active is a boolean")
	}
	return b, true, nil
}

// scimBool reads a boolean of SCIM: Entra ID sends "True" and "False" as strings.
func scimBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		b, err := strconv.ParseBool(strings.ToLower(x))
		return b, err == nil
	}
	return false, false
}

func (q *scimReq) userBody() (*userIn, *edgev1.RelayAnswer) {
	in := &userIn{}
	if err := json.Unmarshal(q.r.GetBody(), in); err != nil {
		return nil, scimError(http.StatusBadRequest, "invalidSyntax", "the body is not a SCIM user")
	}
	return in, nil
}

// loginBase is the base of the login of a new user: the user name before @, as a DNS label.
func loginBase(userName string) string {
	name, _, _ := strings.Cut(strings.ToLower(userName), "@")
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "user"
	}
	return s
}

func (q *scimReq) createUser() *edgev1.RelayAnswer {
	in, bad := q.userBody()
	if bad != nil {
		return bad
	}
	if in.ExternalID == "" || in.UserName == "" {
		return scimError(http.StatusBadRequest, "invalidValue", "externalId (the IdP key) and userName are necessary")
	}
	active, set, bad := in.active()
	if bad != nil {
		return bad
	}
	if !set {
		active = true // a new user without active is active (RFC 7643 §4.1.1 has no default; Okta omits it)
	}
	// The OIDC user of the account (a login before SCIM) is adopted; else a new user.
	var id string
	err := q.s.cfg.State.QueryRowContext(q.ctx, `SELECT id FROM users WHERE idp_id = ? AND idp_key = ? AND deleted_ms IS NULL`,
		q.idp, in.ExternalID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		id, err = ids.New(ids.User, q.s.cfg.Now())
	}
	if err != nil {
		return scimError(http.StatusInternalServerError, "", "the user ID")
	}
	c := &raftv1.ScimUserChange{UserId: id, Create: true, ExternalId: in.ExternalID, UserName: in.UserName,
		Login: loginBase(in.UserName), DisplayName: in.displayName(), Email: in.email(), SetActive: true, Active: active}
	if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_User{User: c}}); err != nil {
		return applyError(err)
	}
	u, err := q.oneUser(id)
	if err != nil || u == nil {
		return scimError(http.StatusInternalServerError, "", "the user")
	}
	return scimJSON(http.StatusCreated, q.userJSON(*u))
}

// patchOp is one operation of a PATCH (RFC 7644 §3.5.2).
type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

func (q *scimReq) patchOps() ([]patchOp, *edgev1.RelayAnswer) {
	var in struct {
		Operations []patchOp `json:"Operations"`
	}
	if err := json.Unmarshal(q.r.GetBody(), &in); err != nil || len(in.Operations) == 0 {
		return nil, scimError(http.StatusBadRequest, "invalidSyntax", "the body is not a SCIM PatchOp")
	}
	for i := range in.Operations {
		in.Operations[i].Op = strings.ToLower(in.Operations[i].Op)
	}
	return in.Operations, nil
}

func (q *scimReq) patchUser(u *scimUser, c *raftv1.ScimUserChange) *edgev1.RelayAnswer {
	ops, bad := q.patchOps()
	if bad != nil {
		return bad
	}
	c.DisplayName, c.Email, c.UserName = u.displayName, u.email, u.userName
	set := func(path string, raw json.RawMessage, remove bool) *edgev1.RelayAnswer {
		var v any
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &v); err != nil {
				return scimError(http.StatusBadRequest, "invalidValue", "the value of "+path)
			}
		}
		str, _ := v.(string)
		switch p := strings.ToLower(path); {
		case p == "active":
			b, ok := scimBool(v)
			if !ok {
				return scimError(http.StatusBadRequest, "invalidValue", "active is a boolean")
			}
			c.SetActive, c.Active = true, b
		case p == "displayname" || p == "name.formatted":
			c.SetProfile, c.DisplayName = true, str
		case p == "username":
			c.SetProfile, c.UserName = true, str
		case strings.HasPrefix(p, "emails"):
			c.SetProfile = true
			if remove {
				c.Email = ""
			} else if str != "" {
				c.Email = str
			} else if l, ok := v.([]any); ok && len(l) > 0 {
				if m, ok := l[0].(map[string]any); ok {
					c.Email, _ = m["value"].(string)
				}
			}
		case p == "externalid" || strings.HasPrefix(p, "name.") || strings.HasPrefix(p, "urn:"):
			// externalId is the IdP key: it does not change; the other attributes are not stored.
		default:
			return scimError(http.StatusBadRequest, "invalidPath", "the path "+path)
		}
		return nil
	}
	for _, op := range ops {
		switch {
		case op.Op != "add" && op.Op != "replace" && op.Op != "remove":
			return scimError(http.StatusBadRequest, "invalidSyntax", "the op "+op.Op)
		case op.Path == "": // Entra ID: a value object without a path
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				return scimError(http.StatusBadRequest, "invalidValue", "a value without a path is an object")
			}
			for k, v := range obj {
				if bad := set(k, v, false); bad != nil {
					return bad
				}
			}
		default:
			if bad := set(op.Path, op.Value, op.Op == "remove"); bad != nil {
				return bad
			}
		}
	}
	return nil
}

// ----- Groups

type scimGroup struct {
	id, displayName, externalID string
	created, updated            int64
	members                     [][2]string // the user ID and the login
}

const scimGroupFrom = ` FROM scim_groups WHERE idp_id = ?`

func (q *scimReq) loadGroups(where string, args ...any) ([]scimGroup, error) {
	return q.loadGroupsPage(where, "", true, args...)
}

// loadGroupsPage reads the groups of a page; the members only when members is true (S-13).
func (q *scimReq) loadGroupsPage(where, page string, members bool, args ...any) ([]scimGroup, error) {
	rows, err := q.s.cfg.State.QueryContext(q.ctx, `SELECT id, display_name, external_id, created_ms, updated_ms`+
		scimGroupFrom+where+` ORDER BY created_ms, id`+page, append([]any{q.idp}, args...)...)
	if err != nil {
		return nil, err
	}
	var out []scimGroup
	for rows.Next() {
		var g scimGroup
		if err := rows.Scan(&g.id, &g.displayName, &g.externalID, &g.created, &g.updated); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if !members {
			break
		}
		mr, err := q.s.cfg.State.QueryContext(q.ctx, `SELECT u.id, u.display_name FROM scim_members m JOIN users u
			ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.id`, out[i].id)
		if err != nil {
			return nil, err
		}
		for mr.Next() {
			var m [2]string
			if err := mr.Scan(&m[0], &m[1]); err != nil {
				mr.Close()
				return nil, err
			}
			out[i].members = append(out[i].members, m)
		}
		mr.Close()
	}
	return out, nil
}

func (q *scimReq) groupJSON(g scimGroup, members bool) map[string]any {
	m := map[string]any{"schemas": []string{scimGroupSchema}, "id": g.id, "displayName": g.displayName,
		"meta": q.meta("Group", g.id, g.created, g.updated)}
	if g.externalID != "" {
		m["externalId"] = g.externalID
	}
	if members {
		l := []map[string]string{}
		for _, x := range g.members {
			l = append(l, map[string]string{"value": x[0], "display": x[1]})
		}
		m["members"] = l
	}
	return m
}

func (q *scimReq) oneGroup(id string) (*scimGroup, error) {
	l, err := q.loadGroups(` AND id = ?`, id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// groupIn is the body of a group.
type groupIn struct {
	DisplayName string `json:"displayName"`
	ExternalID  string `json:"externalId"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

func (g *groupIn) memberIDs() []string {
	var out []string
	for _, m := range g.Members {
		out = append(out, m.Value)
	}
	return out
}

func (q *scimReq) groups(id string) *edgev1.RelayAnswer {
	switch m := q.r.GetMethod(); {
	case id == "" && m == http.MethodGet:
		attr, value, start, count, bad := q.listParams()
		if bad != nil {
			return bad
		}
		var where string
		var args []any
		switch strings.ToLower(attr) {
		case "":
		case "displayname":
			where, args = ` AND display_name = ?`, []any{value}
		case "externalid":
			where, args = ` AND external_id = ?`, []any{value}
		case "id":
			where, args = ` AND id = ?`, []any{value}
		default:
			return scimError(http.StatusBadRequest, "invalidFilter", "the filter attribute "+attr)
		}
		v, _ := url.ParseQuery(q.r.GetQuery())
		members := !strings.Contains(strings.ToLower(v.Get("excludedAttributes")), "members")
		total, err := q.scimCount(scimGroupFrom, where, args...)
		if err != nil {
			return scimError(http.StatusInternalServerError, "", "the groups")
		}
		l, err := q.loadGroupsPage(where, scimPage(start, count), members, args...)
		if err != nil {
			return scimError(http.StatusInternalServerError, "", "the groups")
		}
		var page []any
		for _, g := range l {
			page = append(page, q.groupJSON(g, members))
		}
		return scimList(page, total, start)
	case id == "" && m == http.MethodPost:
		in := &groupIn{}
		if err := json.Unmarshal(q.r.GetBody(), in); err != nil || in.DisplayName == "" {
			return scimError(http.StatusBadRequest, "invalidValue", "a group needs a displayName")
		}
		gid, err := ids.New(ids.ScimGroup, q.s.cfg.Now())
		if err != nil {
			return scimError(http.StatusInternalServerError, "", "the group ID")
		}
		c := &raftv1.ScimGroupChange{GroupId: gid, Create: true, DisplayName: in.DisplayName, ExternalId: in.ExternalID,
			Members: in.memberIDs()}
		if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_Group{Group: c}}); err != nil {
			return applyError(err)
		}
		g, err := q.oneGroup(gid)
		if err != nil || g == nil {
			return scimError(http.StatusInternalServerError, "", "the group")
		}
		return scimJSON(http.StatusCreated, q.groupJSON(*g, true))
	case id == "":
		return scimError(http.StatusMethodNotAllowed, "", "the method")
	}
	g, err := q.oneGroup(id)
	if err != nil {
		return scimError(http.StatusInternalServerError, "", "the group")
	}
	if g == nil {
		return scimError(http.StatusNotFound, "", "no group "+id)
	}
	c := &raftv1.ScimGroupChange{GroupId: id}
	switch q.r.GetMethod() {
	case http.MethodGet:
		return scimJSON(http.StatusOK, q.groupJSON(*g, true))
	case http.MethodDelete:
		c.Delete = true
		if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_Group{Group: c}}); err != nil {
			return applyError(err)
		}
		return &edgev1.RelayAnswer{Status: http.StatusNoContent}
	case http.MethodPut:
		in := &groupIn{}
		if err := json.Unmarshal(q.r.GetBody(), in); err != nil {
			return scimError(http.StatusBadRequest, "invalidSyntax", "the body is not a SCIM group")
		}
		c.DisplayName, c.ExternalId, c.ReplaceMembers, c.Members = in.DisplayName, in.ExternalID, true, in.memberIDs()
	case http.MethodPatch:
		if bad := q.patchGroup(c); bad != nil {
			return bad
		}
	default:
		return scimError(http.StatusMethodNotAllowed, "", "the method")
	}
	if err := q.apply(&raftv1.ApplyScim{Change: &raftv1.ApplyScim_Group{Group: c}}); err != nil {
		return applyError(err)
	}
	if q.r.GetMethod() == http.MethodPatch {
		return &edgev1.RelayAnswer{Status: http.StatusNoContent} // Entra ID and Okta accept 204 for a group
	}
	if g, err = q.oneGroup(id); err != nil || g == nil {
		return scimError(http.StatusInternalServerError, "", "the group")
	}
	return scimJSON(http.StatusOK, q.groupJSON(*g, true))
}

// memberFilter is a path members[value eq "<id>"].
var memberFilter = regexp.MustCompile(`^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)

func (q *scimReq) patchGroup(c *raftv1.ScimGroupChange) *edgev1.RelayAnswer {
	ops, bad := q.patchOps()
	if bad != nil {
		return bad
	}
	values := func(raw json.RawMessage) ([]string, error) {
		var l []struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(raw, &l); err != nil {
			var one struct {
				Value string `json:"value"`
			}
			if err := json.Unmarshal(raw, &one); err != nil {
				return nil, err
			}
			l = append(l, one)
		}
		var out []string
		for _, x := range l {
			out = append(out, x.Value)
		}
		return out, nil
	}
	// The member operations in their order (S-03); the old fields for a cluster before release 0.23.1.
	var ordered []*raftv1.ScimMemberOp
	member := func(o string, l []string) { ordered = append(ordered, &raftv1.ScimMemberOp{Op: o, Members: l}) }
	for _, op := range ops {
		path := strings.TrimSpace(op.Path)
		switch {
		case op.Path == "" && (op.Op == "replace" || op.Op == "add"):
			var obj struct {
				DisplayName string          `json:"displayName"`
				ExternalID  string          `json:"externalId"`
				Members     json.RawMessage `json:"members"`
			}
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				return scimError(http.StatusBadRequest, "invalidValue", "a value without a path is an object")
			}
			c.DisplayName, c.ExternalId = obj.DisplayName, obj.ExternalID
			if len(obj.Members) > 0 {
				l, err := values(obj.Members)
				if err != nil {
					return scimError(http.StatusBadRequest, "invalidValue", "the members")
				}
				member(op.Op, l)
				if op.Op == "replace" {
					c.ReplaceMembers, c.Members = true, l
				} else {
					c.AddMembers = append(c.AddMembers, l...)
				}
			}
		case strings.EqualFold(path, "displayName"):
			var s string
			if err := json.Unmarshal(op.Value, &s); err != nil {
				return scimError(http.StatusBadRequest, "invalidValue", "displayName")
			}
			c.DisplayName = s
		case strings.EqualFold(path, "externalId"):
			_ = json.Unmarshal(op.Value, &c.ExternalId)
		case strings.EqualFold(path, "members"):
			var l []string
			if len(op.Value) > 0 {
				var err error
				if l, err = values(op.Value); err != nil {
					return scimError(http.StatusBadRequest, "invalidValue", "the members")
				}
			}
			switch op.Op {
			case "add":
				member("add", l)
				c.AddMembers = append(c.AddMembers, l...)
			case "remove":
				if len(op.Value) == 0 { // remove all members
					member("replace", nil)
					c.ReplaceMembers, c.Members = true, nil
				} else {
					member("remove", l)
				}
				c.RemoveMembers = append(c.RemoveMembers, l...)
			case "replace":
				member("replace", l)
				c.ReplaceMembers, c.Members = true, l
			default:
				return scimError(http.StatusBadRequest, "invalidValue", fmt.Sprintf("the op %s of the members", op.Op))
			}
		case op.Op == "remove" && memberFilter.MatchString(path):
			u := memberFilter.FindStringSubmatch(path)[1]
			member("remove", []string{u})
			c.RemoveMembers = append(c.RemoveMembers, u)
		default:
			return scimError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("the op %s of the path %q", op.Op, op.Path))
		}
	}
	if on, err := fsm.FeatureOn(q.ctx, q.s.cfg.State, fsm.FeatureFixes0231); err == nil && on && len(ordered) > 0 {
		c.ReplaceMembers, c.Members, c.AddMembers, c.RemoveMembers, c.MemberOps = false, nil, nil, nil, ordered
	}
	return nil
}

// GetScimState returns the SCIM state of an IdP (plan 32 §13.1).
func (a *adminService) GetScimState(ctx context.Context, req *connect.Request[apiv1.GetScimStateRequest]) (*connect.Response[apiv1.GetScimStateResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	idp, err := s.loadIdp(ctx, "name", req.Msg.GetIdp())
	if err != nil {
		return nil, err
	}
	if idp == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("the network has no IdP %q", req.Msg.GetIdp()))
	}
	resp := &apiv1.GetScimStateResponse{}
	var created sql.NullInt64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT (SELECT created_ms FROM scim_tokens WHERE idp_id = ?1),
		(SELECT count(*) FROM scim_users WHERE idp_id = ?1), (SELECT count(*) FROM scim_groups WHERE idp_id = ?1)`,
		idp.id).Scan(&created, &resp.Users, &resp.Groups); err != nil {
		return nil, err
	}
	resp.Token, resp.TokenCreatedMs = created.Valid, created.Int64
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT h.user_id, u.login, h.held_ms FROM scim_held h JOIN users u
		ON u.id = h.user_id WHERE h.idp_id = ? ORDER BY h.held_ms, u.login`, idp.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		h := &apiv1.ScimHeldUser{}
		if err := rows.Scan(&h.UserId, &h.Login, &h.HeldMs); err != nil {
			return nil, err
		}
		resp.Held = append(resp.Held, h)
	}
	return connect.NewResponse(resp), rows.Err()
}

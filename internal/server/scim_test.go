package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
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

// tokenHash is the SHA-256 of the token: the edge sends it, not the token (S-06).
func (e *scimEnv) tokenHash() []byte { sum := sha256.Sum256([]byte(e.token)); return sum[:] }

// scim sends a SCIM request as the edge relays it.
func (e *scimEnv) scim(method, path, body string) *edgev1.RelayAnswer {
	return e.srv.edgeScim(context.Background(), &edgev1.RelayRequest{Id: mustID(ids.Access), Kind: "scim", Method: method,
		Path: "/n/home/scim/v2" + path, ContentType: "application/scim+json", Body: []byte(body), BearerHash: e.tokenHash()})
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
	// S-06 (question 230): a relay request with the token itself (an edge of 0.23.0) is refused, also with the hash.
	a := e.srv.edgeScim(context.Background(), &edgev1.RelayRequest{Id: mustID(ids.Access), Kind: "scim", Method: http.MethodGet,
		Path: "/n/home/scim/v2/Users", Bearer: "mgscim_test-token", BearerHash: sum[:]})
	if a.GetStatus() != http.StatusBadGateway {
		t.Errorf("a request with the token itself: %d %s", a.GetStatus(), a.GetBody())
	}
}

// scimDo sends a request and decodes the answer.
func (e *scimEnv) scimDo(t *testing.T, method, path, body string, want int) map[string]any {
	t.Helper()
	pathOnly, query, _ := strings.Cut(path, "?")
	a := e.srv.edgeScim(context.Background(), &edgev1.RelayRequest{Id: mustID(ids.Access), Kind: "scim", Method: method,
		Path: "/n/home/scim/v2" + pathOnly, Query: query, ContentType: "application/scim+json", Body: []byte(body),
		BearerHash: e.tokenHash()})
	if int(a.GetStatus()) != want {
		t.Fatalf("%s %s: %d, want %d: %s", method, path, a.GetStatus(), want, a.GetBody())
	}
	m := map[string]any{}
	if len(a.GetBody()) > 0 {
		if err := json.Unmarshal(a.GetBody(), &m); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, a.GetBody())
		}
	}
	return m
}

// TestScimResources (release 0.23, plan 32 §13.1): the flow of Entra ID and Okta: the discovery resources, a search
// without a result, a new user, a PATCH without a path with "False", groups with members, DELETE; local users are
// not in SCIM.
func TestScimResources(t *testing.T) {
	e := newScimEnv(t)
	if m := e.scimDo(t, http.MethodGet, "/ServiceProviderConfig", "", 200); m["patch"].(map[string]any)["supported"] != true {
		t.Errorf("ServiceProviderConfig: %v", m)
	}
	e.scimDo(t, http.MethodGet, "/ResourceTypes", "", 200)
	if m := e.scimDo(t, http.MethodGet, `/Users?filter=userName+eq+"alice"`, "", 200); m["totalResults"] != 0.0 {
		t.Errorf("a local user is in SCIM: %v", m)
	}
	u := e.scimDo(t, http.MethodPost, "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId":"oid-dana","userName":"Dana.Smith@corp.example","active":true,"displayName":"Dana Smith",
		"emails":[{"primary":true,"type":"work","value":"dana@corp.example"}]}`, 201)
	id, _ := u["id"].(string)
	if !strings.HasPrefix(id, "usr_") || u["urn:magrathea:params:scim:login"] != "dana-smith" || u["active"] != true {
		t.Fatalf("the new user: %v", u)
	}
	e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"oid-dana","userName":"x"}`, 409)
	if m := e.scimDo(t, http.MethodGet, `/Users?filter=externalId+eq+"oid-dana"`, "", 200); m["totalResults"] != 1.0 {
		t.Errorf("the search by externalId: %v", m)
	}
	if m := e.scimDo(t, http.MethodGet, `/Users?filter=userName+eq+"dana.smith@corp.example"`, "", 200); m["totalResults"] != 1.0 {
		t.Errorf("the search by userName (case-insensitive): %v", m)
	}
	// Entra ID: a PATCH without a path, with the boolean as a string.
	m := e.scimDo(t, http.MethodPatch, "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","value":{"active":"False"}},{"op":"replace","path":"displayName","value":"Dana S."}]}`, 200)
	if m["active"] != false || m["displayName"] != "Dana S." {
		t.Errorf("after the PATCH: %v", m)
	}
	e.scimDo(t, http.MethodPatch, "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`, 200)
	e.scimDo(t, http.MethodGet, "/Users/usr_nope", "", 404)

	// Groups (question 216): a SCIM group with a member; excludedAttributes; PATCH of the members.
	g := e.scimDo(t, http.MethodPost, "/Groups", `{"displayName":"Engineering","externalId":"g-1","members":[{"value":"`+id+`"}]}`, 201)
	gid, _ := g["id"].(string)
	if l, _ := g["members"].([]any); len(l) != 1 {
		t.Errorf("the new group: %v", g)
	}
	if c, err := e.srv.idpCandidates(context.Background(), e.idp); err != nil || len(c) != 1 || c[0].GetValue() != "Engineering" ||
		c[0].GetUsers() != 1 {
		t.Errorf("the candidates: %v %v", c, err)
	}
	l := e.scimDo(t, http.MethodGet, `/Groups?filter=displayName+eq+"Engineering"&excludedAttributes=members`, "", 200)
	if r, _ := l["Resources"].([]any); len(r) != 1 || r[0].(map[string]any)["members"] != nil {
		t.Errorf("the list without members: %v", l)
	}
	e.scimDo(t, http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"remove","path":"members[value eq \"`+id+`\"]"}]}`, 204)
	if g := e.scimDo(t, http.MethodGet, "/Groups/"+gid, "", 200); len(g["members"].([]any)) != 0 {
		t.Errorf("after the removal: %v", g)
	}
	e.scimDo(t, http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+id+`"}]}]}`, 204)
	e.scimDo(t, http.MethodDelete, "/Groups/"+gid, "", 204)
	e.scimDo(t, http.MethodGet, "/Groups/"+gid, "", 404)
	// DELETE of a user is a deactivation, not a removal.
	e.scimDo(t, http.MethodDelete, "/Users/"+id, "", 204)
	if u := e.scimDo(t, http.MethodGet, "/Users/"+id, "", 200); u["active"] != false {
		t.Errorf("after DELETE: %v", u)
	}
	e.scimDo(t, http.MethodPost, "/Users", `{"userName":"no-external-id"}`, 400)
	e.scimDo(t, http.MethodGet, `/Users?filter=name.givenName+sw+"D"`, "", 400)
}

// TestScimPatchOrder (S-03, finding 9 of the assessment of 2026-12-01): the member operations of a PATCH apply in
// the order of the request, in the SCIM group and in the adopted Magrathea group.
func TestScimPatchOrder(t *testing.T) {
	e := newScimEnv(t)
	user := func(ext string) string {
		u := e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"`+ext+`","userName":"`+ext+`@corp.example","active":true}`, 201)
		return u["id"].(string)
	}
	a, b := user("oid-a"), user("oid-b")
	g := e.scimDo(t, http.MethodPost, "/Groups", `{"displayName":"Ops","externalId":"g-ops"}`, 201)
	gid := g["id"].(string)
	grp := mustID(ids.Group)
	if res := e.changeSet(e.owner, op(&raftv1.CreateGroup{Id: grp, Name: "ops"}),
		op(&raftv1.SetGroupIdp{GroupId: grp, IdpId: e.idp, IdpValue: "Ops"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	members := func() (scim, magrathea string) {
		t.Helper()
		var l []string
		for _, m := range e.scimDo(t, http.MethodGet, "/Groups/"+gid, "", 200)["members"].([]any) {
			l = append(l, m.(map[string]any)["value"].(string))
		}
		slices.Sort(l)
		rows, err := column(context.Background(), e.state, `SELECT user_id FROM user_groups WHERE group_id = ? ORDER BY user_id`, grp)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(l, ","), strings.Join(rows, ",")
	}
	ref := func(u string) string { return `[{"value":"` + u + `"}]` }
	// add b, then replace with a: only a.
	e.scimDo(t, http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"add","path":"members","value":`+ref(b)+`},
		{"op":"replace","path":"members","value":`+ref(a)+`}]}`, 204)
	if s, m := members(); s != a || m != a {
		t.Errorf("add, replace: SCIM %q, group %q; want %q", s, m, a)
	}
	// remove a, then add a: a.
	e.scimDo(t, http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"remove","path":"members[value eq \"`+a+`\"]"},
		{"op":"add","path":"members","value":`+ref(a)+`}]}`, 204)
	if s, m := members(); s != a || m != a {
		t.Errorf("remove, add: SCIM %q, group %q; want %q", s, m, a)
	}
	// add b, remove all, add b: b.
	e.scimDo(t, http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"add","path":"members","value":`+ref(b)+`},
		{"op":"remove","path":"members"},{"op":"add","path":"members","value":`+ref(b)+`}]}`, 204)
	if s, m := members(); s != b || m != b {
		t.Errorf("add, remove all, add: SCIM %q, group %q; want %q", s, m, b)
	}
}

// TestScimActiveValue (S-04, finding 10 of the assessment of 2026-12-01): a malformed active is HTTP 400 and
// changes nothing; an omitted active is unchanged (on a create: true); the strings of Entra ID stay.
func TestScimActiveValue(t *testing.T) {
	e := newScimEnv(t)
	e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"oid-x","userName":"x@corp.example","active":"maybe"}`, 400)
	if m := e.scimDo(t, http.MethodGet, `/Users?filter=externalId+eq+"oid-x"`, "", 200); m["totalResults"] != 0.0 {
		t.Errorf("a malformed create made a user: %v", m)
	}
	u := e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"oid-e","userName":"erin@corp.example"}`, 201)
	id := u["id"].(string)
	if u["active"] != true {
		t.Errorf("a create without active: %v", u)
	}
	e.scimDo(t, http.MethodPut, "/Users/"+id, `{"externalId":"oid-e","userName":"erin@corp.example","active":"False"}`, 200)
	e.scimDo(t, http.MethodPut, "/Users/"+id, `{"externalId":"oid-e","userName":"erin@corp.example","active":1}`, 400)
	if u := e.scimDo(t, http.MethodPut, "/Users/"+id, `{"externalId":"oid-e","userName":"erin@corp.example",
		"displayName":"Erin"}`, 200); u["active"] != false || u["displayName"] != "Erin" {
		t.Errorf("a PUT without active: %v", u)
	}
	e.scimDo(t, http.MethodPatch, "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":"yes"}}]}`, 400)
	e.scimDo(t, http.MethodPatch, "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":"True"}}]}`, 200)
	if u := e.scimDo(t, http.MethodGet, "/Users/"+id, "", 200); u["active"] != true {
		t.Errorf("after True: %v", u)
	}
}

// TestScimPaging (S-13, release 0.26): SQL counts and pages the lists; startIndex and count; the members only for
// the groups of the page.
func TestScimPaging(t *testing.T) {
	e := newScimEnv(t)
	for i := range 5 {
		e.scimDo(t, http.MethodPost, "/Users", fmt.Sprintf(`{"externalId":"oid-%d","userName":"u%d@corp.example","active":true}`, i, i), 201)
		e.scimDo(t, http.MethodPost, "/Groups", fmt.Sprintf(`{"displayName":"g%d"}`, i), 201)
	}
	for _, c := range []struct {
		query       string
		total, page int
		first       string
	}{
		{"", 5, 5, "u0@corp.example"},
		{"?startIndex=2&count=2", 5, 2, "u1@corp.example"},
		{"?startIndex=5&count=10", 5, 1, "u4@corp.example"},
		{"?startIndex=9", 5, 0, ""},
		{"?count=0", 5, 0, ""},
		{`?filter=userName+eq+"u3@corp.example"&startIndex=1&count=1`, 1, 1, "u3@corp.example"},
	} {
		m := e.scimDo(t, http.MethodGet, "/Users"+c.query, "", 200)
		r, _ := m["Resources"].([]any)
		if m["totalResults"] != float64(c.total) || len(r) != c.page || m["itemsPerPage"] != float64(c.page) {
			t.Errorf("/Users%s: %v", c.query, m)
			continue
		}
		if c.page > 0 && r[0].(map[string]any)["userName"] != c.first {
			t.Errorf("/Users%s: the first is %v", c.query, r[0])
		}
	}
	m := e.scimDo(t, http.MethodGet, "/Groups?startIndex=4&count=5", "", 200)
	if r, _ := m["Resources"].([]any); m["totalResults"] != 5.0 || len(r) != 2 || r[0].(map[string]any)["displayName"] != "g3" ||
		r[0].(map[string]any)["members"] == nil {
		t.Errorf("/Groups page: %v", m)
	}
}

// TestScimLimitScope (S-559, SR-2026-12-26): a SCIM write computes the limits only of the users that it can change
// (the user of a user request; the members before and after of a group request), not of all devices of the network.
func TestScimLimitScope(t *testing.T) {
	e := newScimEnv(t)
	var mu sync.Mutex
	var scopes []string
	e.srv.limitScopeHook = func(user string) { mu.Lock(); scopes = append(scopes, user); mu.Unlock() }
	took := func() []string {
		mu.Lock()
		defer mu.Unlock()
		s := slices.Clone(scopes)
		scopes = nil
		slices.Sort(s)
		return slices.Compact(s)
	}
	a := e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"oid-a","userName":"ann@corp.example"}`, 201)["id"].(string)
	b := e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"oid-b","userName":"bob@corp.example"}`, 201)["id"].(string)
	took()
	e.scimDo(t, http.MethodPatch, "/Users/"+a, `{"Operations":[{"op":"replace","value":{"displayName":"Ann"}}]}`, 200)
	if s := took(); !slices.Equal(s, []string{a}) {
		t.Errorf("a PATCH of a user: the limits of %q, want only %s", s, a)
	}
	g := e.scimDo(t, http.MethodPost, "/Groups", `{"displayName":"staff","members":[{"value":"`+a+`"}]}`, 201)["id"].(string)
	took()
	e.scimDo(t, http.MethodPatch, "/Groups/"+g, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+b+
		`"}]}]}`, 204)
	want := []string{a, b}
	slices.Sort(want)
	if s := took(); !slices.Equal(s, want) {
		t.Errorf("a PATCH of a group: the limits of %q, want %q", s, want)
	}
}

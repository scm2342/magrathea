package gui

// The login with OIDC and the identity providers (release 0.21, plan 32 §11.1). The IdP redirects the browser to
// http://127.0.0.1:<port of the GUI>/oidc/callback: outside the base and without the cookie (the cookie is for
// localhost). The GUI keeps the one pending login in memory; the node checks the state.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

type oidcPending struct {
	challenge *signv1.Signed
	next      string
	expires   time.Time
	state     string // the state of the authorization URL (S-103: checked before the pending login is used up)
}

func (s *Server) oidcRoutes(mux *http.ServeMux) {
	if !s.o.InApp { // plan 46 §3.8: no OIDC login in the WebView
		mux.HandleFunc("GET /login/oidc", s.oidcBegin)
	}
	mux.HandleFunc("POST /advanced/idps", s.idpPut)
	mux.HandleFunc("POST /advanced/idps/{id}/remove", s.idpRemove)
	mux.HandleFunc("POST /advanced/identity-rules", s.identityRulesSet)
	mux.HandleFunc("POST /advanced/identity-rules/test", s.identityRulesTest)
	mux.HandleFunc("POST /advanced/oidc-role-device", s.oidcRoleDeviceSet)
	mux.HandleFunc("POST /advanced/oidc-local-credentials", s.oidcLocalCredentialsSet)
	mux.HandleFunc("POST /advanced/idps/{id}/descriptor", s.idpDescriptor)
	mux.HandleFunc("POST /advanced/rule-memberships/{user}/{group}/{action}", s.ruleMembership)
	mux.HandleFunc("POST /advanced/idp-groups/{idp}/adopt", s.idpAdopt)
	mux.HandleFunc("POST /groups/{id}/idp", s.groupIdp)
	mux.HandleFunc("POST /advanced/idps/{id}/scim-token", s.scimToken)
	mux.HandleFunc("POST /advanced/idps/{id}/scim-token/remove", s.scimTokenRemove)
	mux.HandleFunc("POST /advanced/idps/{id}/scim-hold/{verb}", s.scimHold)
	mux.HandleFunc("POST /advanced/edges", s.edgeAttach)
	mux.HandleFunc("POST /advanced/edges/detach", s.edgeDetach)
	mux.HandleFunc("POST /access-requests/{verb}", s.accessSet)
	mux.HandleFunc("POST /access-requests/{id}/{verb}", s.accessDecide)
}

// oidcBegin begins a login (or a step-up, stepup=1) with the IdP and sends the browser to it. A GET: a form POST
// can not redirect to another site (the CSP form-action).
func (s *Server) oidcBegin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	next, idp, stepUp := safeNext(q.Get("next")), q.Get("idp"), q.Get("stepup") == "1"
	back := "/login?next=" + urlQuery(next)
	if stepUp {
		back = next
	}
	s.mu.Lock()
	port := s.port
	s.mu.Unlock()
	var begin *apiv1.BeginOidcLoginResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		begin, err = s.b.BeginOidc(ctx, &apiv1.BeginOidcLoginRequest{Idp: idp, Flow: "loopback", Port: uint32(port),
			StepUp: stepUp})
		return err
	})
	if err != nil {
		fail(w, r, back, "Login with "+idp+": "+errText(err))
		return
	}
	s.mu.Lock()
	var state string
	if u, err := url.Parse(begin.GetAuthorizationUrl()); err == nil {
		state = u.Query().Get("state")
	}
	s.oidc = &oidcPending{challenge: begin.GetChallenge(), next: next, expires: time.UnixMilli(begin.GetExpiresMs()),
		state: state}
	s.mu.Unlock()
	http.Redirect(w, r, begin.GetAuthorizationUrl(), http.StatusSeeOther)
}

// pageURL is the absolute URL of a page (with the host localhost of the cookie) and a notice.
func (s *Server) pageURL(path, notice string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := fmt.Sprintf("http://localhost:%d%s%s", s.port, s.prefix, strings.TrimPrefix(path, "/"))
	if notice != "" {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		u += sep + "notice=" + url.QueryEscape(notice)
	}
	return u
}

// callbackPage is the answer of the callback without the base (S-268): a short text, HTTP 400.
func callbackPage(w http.ResponseWriter, why string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, "Magrathea: %s\nGo back to the page of Magrathea in your browser and start the login again.\n", why)
}

// oidcCallback completes the pending login with the redirect of the IdP.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	p := s.oidc
	// S-103 (SR-2026-12-04): a redirect with another state (another local process, an old tab) does not use up the
	// pending login; the redirect of the IdP still completes it.
	wrong := p != nil && p.state != "" && subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1
	if !wrong {
		s.oidc = nil
	}
	s.mu.Unlock()
	// S-268 (SR-2026-12-12): the callback is outside the base and needs no cookie. Only a redirect with the state of
	// the pending login gets the base (in the redirect to the page); else a fixed page without it (F40).
	if p == nil || s.o.Now().After(p.expires) {
		callbackPage(w, "No OIDC login waits.")
		return
	}
	if wrong {
		callbackPage(w, "The state of the redirect does not match the login that waits (an old tab?).")
		return
	}
	login := loginResult{notice: "Logged in."}
	err := s.do(r, func(ctx context.Context) error {
		_, err := s.b.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: p.challenge, State: q.Get("state"),
			Code: q.Get("code"), Error: q.Get("error")})
		if err == nil {
			s.loggedIn(ctx)
			login = s.loginNotice(ctx) // plan 68 §4.6
		}
		if err == nil && s.o.OnLogin != nil {
			err = s.o.OnLogin()
		}
		return err
	})
	if err != nil {
		http.Redirect(w, r, s.landingURL("/login?next="+url.QueryEscape(p.next), "Login: "+errText(err)), http.StatusSeeOther)
		return
	}
	next := p.next
	if s.o.LoginOnly {
		next = "/done"
	}
	http.Redirect(w, r, s.landingURL(login.path(next), login.notice), http.StatusSeeOther)
}

// landingPath is the landing page after the redirect of the IdP, below the base.
const landingPath = "/oidc/landing"

// landingTicket is the target of the landing page, with a single-use ticket (S-307: the landing page needs no cookie,
// so it does not take the target and the text from the URL; another page could give them).
type landingTicket struct {
	id      string
	target  string
	expires time.Time
}

// landingURL is the URL of the landing page that goes on to the page path with the notice. The browser comes to the
// callback from the IdP, another site; a redirect from there to the page carries no cookie of the GUI (SameSite=Strict:
// the chain of redirects started on another site). The landing page needs no cookie; its refresh is a new navigation
// from localhost, with the cookie. The URL has only a single-use ticket; the target stays on the server.
func (s *Server) landingURL(path, notice string) string {
	t := &landingTicket{id: randomToken(), target: s.pageURL(safeNext(path), notice), expires: s.o.Now().Add(5 * time.Minute)}
	s.mu.Lock()
	s.landingT = t
	s.mu.Unlock()
	return s.pageURL(landingPath+"?t="+url.QueryEscape(t.id), "")
}

var landingPage = template.Must(template.New("landing").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0; url={{.}}">
<title>Magrathea</title></head><body><p><a href="{{.}}">Continue</a></p></body></html>
`))

// landing serves the landing page (no cookie necessary): a refresh to the target of the ticket, or to the start page
// for an unknown, used or old ticket.
func (s *Server) landing(w http.ResponseWriter, r *http.Request) {
	target := s.pageURL("/device", "")
	got := r.URL.Query().Get("t")
	s.mu.Lock()
	if t := s.landingT; t != nil && got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(t.id)) == 1 {
		s.landingT = nil
		if s.o.Now().Before(t.expires) {
			target = t.target
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = landingPage.Execute(w, template.URL(target))
}

// idpPut adds or changes an IdP (as admin idp put; critical). The secrets are sealed on this device.
func (s *Server) idpPut(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	f := r.PostFormValue
	spec := admin.IdpSpec{Name: strings.TrimSpace(f("name")), Issuer: strings.TrimSpace(f("issuer")),
		KeyClaim: strings.TrimSpace(f("keyclaim")), LoginClaim: strings.TrimSpace(f("loginclaim")), Coupling: f("coupling"),
		InsecureHTTP: f("insecure") == "on"}
	for _, k := range []string{"browser", "device", "web"} {
		if id := strings.TrimSpace(f(k)); id != "" {
			spec.Clients = append(spec.Clients, admin.IdpClientSpec{Kind: k, ClientID: id, Secret: f(k + "secret")})
		} else if f(k+"secret") != "" {
			fail(w, r, back, "The secret of the client "+k+" needs its client ID; nothing changed.")
			return
		}
	}
	// The limits (idp put -refresh-interval …; plan 55 §6): merged with the current settings of the IdP.
	limits := map[string]string{}
	for _, l := range admin.IdpSettingFields {
		limits[l.Name] = f(l.Name)
	}
	var op *raftv1.PutIdp
	err := s.do(r, func(ctx context.Context) (err error) {
		var old *raftv1.IdpSettings
		list, err := s.b.ListIdps(ctx)
		if err != nil {
			return err
		}
		for _, i := range list {
			if i.GetName() == spec.Name {
				old = i.GetSettings()
			}
		}
		if spec.Settings, err = admin.IdpSettingsWith(old, limits, ""); err != nil {
			return err
		}
		op, err = s.b.PutIdpOp(ctx, spec)
		return err
	})
	if err == nil && op.GetIssuer() == "" {
		err = fmt.Errorf("a new IdP needs the issuer")
	}
	if err != nil {
		fail(w, r, back, "Identity provider: "+errText(err))
		return
	}
	note := "The linked accounts of the IdP can log in as their users. Register the redirect URI " +
		admin.LoopbackRedirect + " (any port) for the client browser at the IdP."
	if op.GetInsecureHttp() {
		note += " Plain HTTP: an attacker on the path can log in as each linked user; only for tests."
	}
	s.change(w, r, back, "Apply", "The identity provider "+op.GetName()+" ("+op.GetIssuer()+")", note, admin.Op(op))
}

func (s *Server) idpRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	var list []*apiv1.Idp
	if err := s.do(r, func(ctx context.Context) (err error) { list, err = s.b.ListIdps(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	for _, i := range list {
		if i.GetId() == r.PathValue("id") {
			s.changeFor(w, r, back, i.GetName(), "Remove", "Remove the identity provider "+i.GetName(), "Only an IdP without users can go.",
				admin.RemoveIdpOp(i.GetId()))
			return
		}
	}
	fail(w, r, back, "No identity provider "+r.PathValue("id")+".")
}

// userIdp sets the IdP account of a user (as admin user idp; critical).
func (s *Server) userIdp(w http.ResponseWriter, r *http.Request, u *apiv1.User) {
	const back = "/users"
	idp, key := strings.TrimSpace(r.PostFormValue("idp")), strings.TrimSpace(r.PostFormValue("key"))
	if (idp == "") != (key == "") {
		fail(w, r, back, "Give the IdP and the account, or neither (no account); nothing changed.")
		return
	}
	var op *raftv1.SetUserIdp
	if err := s.do(r, func(ctx context.Context) (err error) {
		op, err = s.b.LinkUserIdpOp(ctx, u.GetLogin(), idp, key)
		return err
	}); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	verb, title := "Unlink", "No IdP account for "+u.GetLogin()
	note := "The account of the IdP can no longer log in as the user. The user logs in only with the credentials of " +
		"Magrathea (a password and TOTP, or a passkey)."
	if idp != "" {
		verb, title = "Link", fmt.Sprintf("The account %q of the IdP %s for %s", key, idp, u.GetLogin())
		note = "The account of the IdP can log in as the user, with the roles of the user."
	}
	s.change(w, r, back, verb, title, note, admin.Op(op))
}

// identityRulesSet sets the identity rules (as admin idp rules set; critical). The node type-checks them.
func (s *Server) identityRulesSet(w http.ResponseWriter, r *http.Request) {
	text := strings.ReplaceAll(r.PostFormValue("rules"), "\r\n", "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	s.change(w, r, "/advanced", "Apply", "The identity rules", "The rules act at each login and on future users too: who is "+
		"denied, the groups, and the mode and the profile of a new device.",
		admin.Op(&raftv1.SetIdentityRules{Text: text}))
}

// oidcRoleDeviceSet sets oidc.role_device (as admin idp role-device; critical; S-16, release 0.24).
func (s *Server) oidcRoleDeviceSet(w http.ResponseWriter, r *http.Request) {
	mode := r.PostFormValue("mode")
	s.change(w, r, "/advanced", "Apply", "A new OIDC device of a user with a role: "+mode, "role-waits: the roles of the user "+
		"wait on the new device for an approver; device-waits: the device waits; none: no limit (critical; one "+
		"compromised server node can then use the roles of an owner).", admin.Op(&raftv1.SetOidcRoleDevice{Mode: mode}))
}

// oidcLocalCredentialsSet sets oidc.local_credentials (as admin idp local-credentials; release 0.36, plan 32 §2.11).
func (s *Server) oidcLocalCredentialsSet(w http.ResponseWriter, r *http.Request) {
	mode := r.PostFormValue("mode")
	s.change(w, r, "/advanced", "Apply", "A password and TOTP of Magrathea for the users of an IdP: "+mode, "refused: the users "+
		"of an IdP log in only with the IdP (its MFA, its offboarding); their passkeys stay for the step-up. "+
		"permitted: also with a password and TOTP of Magrathea, past the IdP.",
		admin.Op(&raftv1.SetOidcLocalCredentials{Mode: mode}))
}

// idpDescriptor gives a join file without a token for the enrollment with the IdP (as admin idp descriptor).
func (s *Server) idpDescriptor(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	var list []*apiv1.Idp
	var text string
	err := s.do(r, func(ctx context.Context) (err error) {
		valid, err := parseValid(r)
		if err != nil {
			return err
		}
		if list, err = s.b.ListIdps(ctx); err != nil {
			return err
		}
		for _, i := range list {
			if i.GetId() == r.PathValue("id") {
				text, err = s.b.IdpDescriptor(ctx, i.GetName(), valid)
				return err
			}
		}
		return fmt.Errorf("no identity provider %s", r.PathValue("id"))
	})
	if err != nil {
		fail(w, r, back, "Join descriptor: "+errText(err))
		return
	}
	// The join file as a download (as the backup): not a secret; each user of the IdP can enroll a device with it.
	s.attachment(w, r, back, "magrathea-oidc.mgjoin", []byte(text+"\n"))
}

// ruleMembership approves or rejects a proposal of approve (as admin idp membership; high).
func (s *Server) ruleMembership(w http.ResponseWriter, r *http.Request) {
	approve := r.PathValue("action") == "approve"
	if !approve && r.PathValue("action") != "reject" {
		http.NotFound(w, r)
		return
	}
	verb := map[bool]string{true: "Approve", false: "Reject"}[approve]
	s.change(w, r, "/advanced", verb, verb+" the membership of a rule with approve", "The user gets the group (or not) as the "+
		"identity rules propose it; a rejection stays while the rule gives the group.",
		admin.Op(&raftv1.DecideRuleMembership{UserId: r.PathValue("user"), GroupId: r.PathValue("group"), Approve: approve}))
}

// idpAdopt makes a group for a candidate of the IdP (a new group, IdP-managed; high).
func (s *Server) idpAdopt(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	name, value := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("value")
	var list []*apiv1.Idp
	if err := s.do(r, func(ctx context.Context) (err error) { list, err = s.b.ListIdps(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	idp := ""
	for _, i := range list {
		if i.GetId() == r.PathValue("idp") {
			idp = i.GetId()
		}
	}
	gid, err := s.b.NewID(ids.Group)
	if idp == "" || err != nil || name == "" || value == "" {
		fail(w, r, back, "Adopt: the IdP, the name and the value are necessary; nothing changed.")
		return
	}
	s.change(w, r, back, "Adopt", "Adopt the value "+value+" as the group "+name, "The users of the IdP with the value become "+
		"members at once; a new group has no policy rule, so it gives no access alone.",
		admin.Op(&raftv1.CreateGroup{Id: gid, Name: name}), admin.Op(&raftv1.SetGroupIdp{GroupId: gid, IdpId: idp, IdpValue: value}))
}

// groupIdp sets the IdP value of a group (as admin group idp; high).
func (s *Server) groupIdp(w http.ResponseWriter, r *http.Request) {
	const back = "/groups"
	idp, value := strings.TrimSpace(r.PostFormValue("idp")), strings.TrimSpace(r.PostFormValue("value"))
	var groups []*apiv1.Group
	var op *raftv1.SetGroupIdp
	var group *apiv1.Group
	err := s.do(r, func(ctx context.Context) (err error) {
		if groups, err = s.b.Groups(ctx); err != nil {
			return err
		}
		for _, g := range groups {
			if g.GetId() == r.PathValue("id") {
				group = g
				if op, err = s.b.GroupIdpOp(ctx, g.GetName(), idp, value); err == nil {
					op.Approve = r.PostFormValue("approve") == "on"
				}
				return err
			}
		}
		return fmt.Errorf("no group %s", r.PathValue("id"))
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	now := idpValueText(idp, value, op.GetApprove())
	s.change(w, r, back, "Apply", "The IdP value of the group "+group.GetName()+": "+now, "Before: "+
		idpValueText(group.GetIdp(), group.GetIdpValue(), group.GetIdpApprove())+". After: "+now+
		". An IdP-managed group gets its users from the IdP.", admin.Op(op))
}

// idpValueText is the IdP value of a group for a review: "none" (a group of Magrathea), or "corp value admins" with
// "each membership a proposal" for approve.
func idpValueText(idp, value string, approve bool) string {
	if idp == "" {
		return "none"
	}
	out := idp + " value " + value
	if approve {
		out += ", each membership a proposal"
	}
	return out
}

// edgeAttach attaches the network to an edge (as admin edge attach; high).
func (s *Server) edgeAttach(w http.ResponseWriter, r *http.Request) {
	op := &raftv1.SetEdgeAttachment{PublicUrl: strings.TrimSpace(r.PostFormValue("url")),
		RelayUrl: strings.TrimSpace(r.PostFormValue("relay"))}
	if pin := strings.TrimSpace(r.PostFormValue("spki")); pin != "" {
		b, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
		if err != nil || len(b) != 32 {
			fail(w, r, "/advanced", "The pin: 32 bytes in hex; nothing changed.")
			return
		}
		op.Spki = b
	}
	s.change(w, r, "/advanced", "Attach", "Attach the network to the edge "+op.GetPublicUrl(), "The credential nodes publish the "+
		"public bundle to the edge and poll it; the OIDC redirect and SCIM can then go through it.", admin.Op(op))
}

func (s *Server) edgeDetach(w http.ResponseWriter, r *http.Request) {
	u := r.PostFormValue("url")
	s.change(w, r, "/advanced", "Detach", "Detach the network from the edge "+u, "", admin.Op(&raftv1.SetEdgeAttachment{PublicUrl: u, Remove: true}))
}

// accessSet turns the access requests on or off (as admin access on|off).
func (s *Server) accessSet(w http.ResponseWriter, r *http.Request) {
	on := r.PathValue("verb") == "on"
	if !on && r.PathValue("verb") != "off" {
		http.NotFound(w, r)
		return
	}
	title := map[bool]string{true: "Accept access requests", false: "Accept no access requests"}[on]
	s.change(w, r, "/devices", turn(on), title, "On: devices without a credential can ask for access; an approver decides. "+
		"Off deletes the open requests.", admin.Op(&raftv1.SetRequestAccess{On: on}))
}

// accessDecide approves or denies an access request (as admin access approve|deny).
func (s *Server) accessDecide(w http.ResponseWriter, r *http.Request) {
	const back = "/devices"
	verb := r.PathValue("verb")
	var owner *admin.AccessOwner
	switch verb {
	case "deny":
	case "approve":
		name := strings.TrimSpace(r.PostFormValue("owner"))
		owner = &admin.AccessOwner{Mode: r.PostFormValue("mode")}
		switch r.PostFormValue("kind") {
		case "user":
			owner.User = name
		case "profile":
			owner.Profile = name
		default:
			// The roles of the new user (access approve -roles; critical with a role, as user create).
			owner.NewUser = &raftv1.CreateUser{Login: name, DisplayName: strings.TrimSpace(r.PostFormValue("display")),
				Roles: formRoles(r)}
		}
	default:
		http.NotFound(w, r)
		return
	}
	var op *raftv1.DecideAccessRequest
	err := s.do(r, func(ctx context.Context) (err error) {
		op, err = s.b.AccessDecisionOp(ctx, r.PathValue("id"), owner)
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	if verb == "deny" {
		s.change(w, r, back, "Deny", "Deny the access request", "", admin.Op(op))
		return
	}
	s.change(w, r, back, "Approve", "Approve the access request", "The device gets the lowest free address and its certificates "+
		"at its next poll. Compare the verification code with the person first.", admin.Op(op))
}

// scimToken makes a new SCIM token of an IdP (as admin idp scim-token; critical): the review shows the token one time;
// the state gets only its hash.
func (s *Server) scimToken(w http.ResponseWriter, r *http.Request) {
	token, err := admin.NewScimToken()
	if err != nil {
		fail(w, r, "/advanced", errText(err))
		return
	}
	sum := sha256.Sum256([]byte(token))
	s.change(w, r, "/advanced", "Create", "A new SCIM token", "Copy the token now; it is shown only here, and it is valid when "+
		"this change applies (a new token replaces the old one): "+token+" — the SCIM URL is <the edge>/scim/v2.",
		admin.Op(&raftv1.SetScimToken{IdpId: r.PathValue("id"), TokenHash: sum[:]}))
}

func (s *Server) scimTokenRemove(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "/advanced", "Remove", "Remove the SCIM token", "SCIM stops for this IdP.",
		admin.Op(&raftv1.SetScimToken{IdpId: r.PathValue("id"), Remove: true}))
}

// scimHold decides about the deactivations that the mass brake held (as admin idp scim-hold; high).
func (s *Server) scimHold(w http.ResponseWriter, r *http.Request) {
	approve := r.PathValue("verb") == "approve"
	if !approve && r.PathValue("verb") != "reject" {
		http.NotFound(w, r)
		return
	}
	title := map[bool]string{true: "Apply the held SCIM deactivations", false: "Drop the held SCIM deactivations"}[approve]
	verb := map[bool]string{true: "Apply", false: "Drop"}[approve]
	s.change(w, r, "/advanced", verb, title, "The mass brake held these deactivations of SCIM: apply them, or keep the users "+
		"active when the IdP was wrong.", admin.Op(&raftv1.DecideScimHold{IdpId: r.PathValue("id"), Approve: approve}))
}

// identityRulesTest tests the rules of the form with the claims of an ID token, on this device and without a change
// (as admin idp rules test).
func (s *Server) identityRulesTest(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	if s.o.RulesTest == nil {
		fail(w, r, back, "The test of the rules needs CEL, which this app does not have: magrathea admin idp rules test "+
			"-idp <name> -claims <file> <rules file>.")
		return
	}
	text := strings.ReplaceAll(r.PostFormValue("rules"), "\r\n", "\n")
	idp := strings.TrimSpace(r.PostFormValue("idp"))
	var claims map[string]any
	if err := json.Unmarshal([]byte(r.PostFormValue("claims")), &claims); err != nil || idp == "" {
		fail(w, r, back, "The test: the IdP and the claims of an ID token as a JSON object.")
		return
	}
	out, err := s.o.RulesTest(text, idp, claims, strings.TrimSpace(r.PostFormValue("login")))
	if err != nil {
		fail(w, r, back, "The rules: "+errText(err))
		return
	}
	res := result{notice: "The test of the identity rules for the IdP " + idp + " (nothing changed).",
		files: []resultFile{{Name: "rules-test.txt", Text: out}}}
	id := s.addReview(r, &review{title: "The test of the identity rules", back: back, done: &res})
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

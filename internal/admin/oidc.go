package admin

// The OIDC identity providers and the login with OIDC (release 0.21, plan 32 §11.1).

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
)

// OidcCallbackPath is the path of the loopback redirect (plan 32 §3).
const OidcCallbackPath = "/oidc/callback"

// LoopbackRedirect is the redirect URI to register at the IdP for the client browser: any port (RFC 8252 7.3).
const LoopbackRedirect = "http://127.0.0.1" + OidcCallbackPath

// ListIdps returns the IdPs of the network.
func (c *Client) ListIdps(ctx context.Context) ([]*apiv1.Idp, error) {
	resp, err := c.idps(ctx)
	return resp.GetIdps(), err
}

func (c *Client) idps(ctx context.Context) (*apiv1.ListIdpsResponse, error) {
	var resp *connect.Response[apiv1.ListIdpsResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListIdps(ctx, connect.NewRequest(&apiv1.ListIdpsRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// IdentityRules returns the text of the identity rules (plan 32 §7.4).
func (c *Client) IdentityRules(ctx context.Context) (string, error) {
	resp, err := c.idps(ctx)
	return resp.GetIdentityRules(), err
}

// Idp finds an IdP by name (nil: none).
func (c *Client) Idp(ctx context.Context, name string) (*apiv1.Idp, error) {
	list, err := c.ListIdps(ctx)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		if i.GetName() == name {
			return i, nil
		}
	}
	return nil, nil
}

// IdpClientSpec is a client of IdpSpec. Auth empty: secret with a Secret or when the client has a sealed secret
// already (it stays), else none. Secret empty with Auth secret: the client keeps its sealed secret.
type IdpClientSpec struct {
	Kind, ClientID, Auth, Secret string
}

// IdpSpec is the input of PutIdpOp. Empty fields get the defaults (sub, preferred_username, account); for an IdP
// that exists, they keep its values.
type IdpSpec struct {
	Name, Issuer, KeyClaim, LoginClaim, Coupling string
	InsecureHTTP                                 bool
	Clients                                      []IdpClientSpec // nil: the clients stay (an IdP that exists)
}

// PutIdpOp makes the operation PutIdp: a new IdP, or the IdP with the name with changes. The secrets are sealed to
// the credential key of the network on this device: they are never in plain text in the change set.
func (c *Client) PutIdpOp(ctx context.Context, spec IdpSpec) (*raftv1.PutIdp, error) {
	old, err := c.Idp(ctx, spec.Name)
	if err != nil {
		return nil, err
	}
	op := &raftv1.PutIdp{Name: spec.Name, Issuer: spec.Issuer, KeyClaim: spec.KeyClaim, LoginClaim: spec.LoginClaim,
		Coupling: spec.Coupling, InsecureHttp: spec.InsecureHTTP}
	pick := func(v, was, def string) string {
		switch {
		case v != "":
			return v
		case was != "":
			return was
		}
		return def
	}
	oldClients := map[string]*apiv1.IdpClientInfo{}
	if old != nil {
		op.Id = old.GetId()
		op.InsecureHttp = spec.InsecureHTTP || (spec.Issuer == "" && old.GetInsecureHttp())
		for _, cl := range old.GetClients() {
			oldClients[cl.GetKind()] = cl
		}
	} else if op.Id, err = c.NewID(ids.Idp); err != nil {
		return nil, err
	}
	op.Issuer = pick(spec.Issuer, old.GetIssuer(), "")
	op.KeyClaim = pick(spec.KeyClaim, old.GetKeyClaim(), "sub")
	op.LoginClaim = pick(spec.LoginClaim, old.GetLoginClaim(), "preferred_username")
	op.Coupling = pick(spec.Coupling, old.GetCoupling(), "account")
	if spec.Clients == nil {
		for _, cl := range old.GetClients() {
			op.Clients = append(op.Clients, &raftv1.IdpClient{Kind: cl.GetKind(), ClientId: cl.GetClientId(), Auth: cl.GetAuth(),
				SealedSecret: cl.GetSealedSecret()})
		}
		return op, nil
	}
	var pub *[32]byte
	for _, s := range spec.Clients {
		cl := &raftv1.IdpClient{Kind: s.Kind, ClientId: s.ClientID, Auth: s.Auth}
		if cl.Auth == "" { // a new secret, or the sealed secret of the client stays
			cl.Auth = "none"
			if s.Secret != "" || oldClients[s.Kind].GetHasSecret() {
				cl.Auth = "secret"
			}
		}
		if cl.Auth == "secret" {
			switch {
			case s.Secret != "":
				if pub == nil {
					if pub, err = c.credentialKey(ctx); err != nil {
						return nil, err
					}
				}
				if cl.SealedSecret, err = credential.Seal(pub, &raftv1.CredentialSecret{Version: 1,
					UserId: credential.IdpSecretUser(op.Id), CredentialId: s.Kind,
					Secret: &raftv1.CredentialSecret_IdpClientSecret{IdpClientSecret: s.Secret}}); err != nil {
					return nil, err
				}
			case oldClients[s.Kind].GetHasSecret():
				cl.SealedSecret = oldClients[s.Kind].GetSealedSecret()
			default:
				return nil, fmt.Errorf("admin: the client %s needs its secret", s.Kind)
			}
		}
		op.Clients = append(op.Clients, cl)
	}
	return op, nil
}

// RemoveIdpOp is the operation RemoveIdp.
func RemoveIdpOp(id string) *raftv1.Operation { return Op(&raftv1.RemoveIdp{Id: id}) }

// LinkUserIdpOp makes the operation SetUserIdp for the login: the account (the value of the key claim) of the IdP
// with the name; idp empty removes the link.
func (c *Client) LinkUserIdpOp(ctx context.Context, login, idp, key string) (*raftv1.SetUserIdp, error) {
	user, err := c.UserID(ctx, login)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetUserIdp{UserId: user}
	if idp == "" {
		return op, nil
	}
	i, err := c.Idp(ctx, idp)
	if err != nil {
		return nil, err
	}
	if i == nil {
		return nil, fmt.Errorf("admin: no IdP %q", idp)
	}
	op.IdpId, op.IdpKey = i.GetId(), key
	return op, nil
}

// BeginOidc begins a login (or a step-up) with the IdP.
func (c *Client) BeginOidc(ctx context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error) {
	var resp *connect.Response[apiv1.BeginOidcLoginResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.BeginOidcLogin(ctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// CompleteOidc completes a login: it keeps the session in c.Session. pending: a device grant that the user did
// not confirm yet.
func (c *Client) CompleteOidc(ctx context.Context, req *apiv1.CompleteOidcLoginRequest) (pending bool, err error) {
	var resp *connect.Response[apiv1.CompleteOidcLoginResponse]
	err = c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.CompleteOidcLogin(ctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		return false, err
	}
	if resp.Msg.GetPending() {
		return true, nil
	}
	c.Session, c.userID = resp.Msg.GetSession(), ""
	return false, nil
}

// OidcOptions are the options of a login with OIDC.
type OidcOptions struct {
	Idp           string
	StepUp        bool
	ChangeSetHash []byte
	// Open opens the authorization URL in a browser (the loopback flow); it can only print it.
	Open func(url string) error
	// Show shows the user code of the device grant; Device selects the device grant.
	Device bool
	Show   func(userCode, uri, uriComplete string)
	// OnSuccess runs after the login in the handler of the redirect (the loopback flow), before the answer to the
	// browser (the web GUI saves the session); Redirect, when set, is the page of the answer (a redirect).
	OnSuccess func() error
	Redirect  string
}

// LoginOidc logs in with the IdP: the loopback flow (a listener on 127.0.0.1 with a random port gets the redirect)
// or the device grant. It keeps the session in c.Session.
func (c *Client) LoginOidc(ctx context.Context, o OidcOptions) error {
	req := &apiv1.BeginOidcLoginRequest{Idp: o.Idp, StepUp: o.StepUp, ChangeSetHash: o.ChangeSetHash}
	if o.Device {
		req.Flow = "device"
		begin, err := c.BeginOidc(ctx, req)
		if err != nil {
			return err
		}
		if o.Show != nil {
			o.Show(begin.GetUserCode(), begin.GetVerificationUri(), begin.GetVerificationUriComplete())
		}
		interval := time.Duration(max(begin.GetIntervalMs(), 1000)) * time.Millisecond
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
			}
			if time.Now().UnixMilli() > begin.GetExpiresMs() {
				return errors.New("admin: the user code expired; start again")
			}
			pending, err := c.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: begin.GetChallenge()})
			if err != nil || !pending {
				return err
			}
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	req.Flow, req.Port = "loopback", uint32(l.Addr().(*net.TCPAddr).Port)
	begin, err := c.BeginOidc(ctx, req)
	if err != nil {
		return err
	}
	// The handler completes the login and shows the result in the browser; only the first redirect counts.
	done := make(chan error, 1)
	var once sync.Once
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != OidcCallbackPath {
			http.NotFound(w, r)
			return
		}
		first := false
		once.Do(func() { first = true })
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !first {
			fmt.Fprint(w, "<p>Magrathea: this login is used already. You can close this page.</p>")
			return
		}
		q := r.URL.Query()
		_, err := c.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: begin.GetChallenge(), State: q.Get("state"),
			Code: q.Get("code"), Error: q.Get("error")})
		if err == nil && o.OnSuccess != nil {
			err = o.OnSuccess()
		}
		switch {
		case err == nil && o.Redirect != "":
			http.Redirect(w, r, o.Redirect, http.StatusSeeOther)
		case err == nil:
			fmt.Fprint(w, "<p>Magrathea: the login is complete. You can close this page.</p>")
		default:
			fmt.Fprintf(w, "<p>Magrathea: the login failed: %s</p>", html.EscapeString(err.Error()))
			if o.Redirect != "" {
				fmt.Fprintf(w, `<p><a href="%s">Back to Magrathea</a></p>`, html.EscapeString(o.Redirect))
			}
		}
		done <- err
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	if o.Open != nil {
		if err := o.Open(begin.GetAuthorizationUrl()); err != nil {
			return err
		}
	}
	wait, cancel := context.WithDeadline(ctx, time.UnixMilli(begin.GetExpiresMs()))
	defer cancel()
	select {
	case <-wait.Done():
		return errors.New("admin: no answer of the browser; start again")
	case err := <-done:
		return err
	}
}

// IdpText is the text of an IdP: the settings, the clients, the redirect URI to register.
func IdpText(i *apiv1.Idp) string {
	var b strings.Builder
	fmt.Fprintf(&b, "name:        %s\nissuer:      %s\nkey claim:   %s\nlogin claim: %s\ncoupling:    %s\nusers:       %d\n",
		i.GetName(), i.GetIssuer(), i.GetKeyClaim(), i.GetLoginClaim(), i.GetCoupling(), i.GetUsers())
	if i.GetInsecureHttp() {
		b.WriteString("WARNING:     plain HTTP to the IdP (only for tests)\n")
	}
	for _, cl := range i.GetClients() {
		secret := ""
		if cl.GetHasSecret() {
			secret = " (secret sealed to the credential key)"
		}
		fmt.Fprintf(&b, "client %-7s %s, auth %s%s\n", cl.GetKind()+":", cl.GetClientId(), cl.GetAuth(), secret)
	}
	fmt.Fprintf(&b, "redirect URI of the client browser (any port, RFC 8252): %s\n", LoopbackRedirect)
	b.WriteString("  (Keycloak: http://127.0.0.1/*; the device grant needs no redirect URI)\n")
	return b.String()
}

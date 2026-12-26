package mobile

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/onboard"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/generation"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The login of the user on this device (plans/13): the credentials (password, TOTP, recovery codes) and the
// session. The session is bound to the device key and to the operating-system user; the app is one user.

// osUser is the operating-system user of the app for the server.
const osUser = "android"

// authTimeout limits one call of the login API.
const authTimeout = 2 * time.Minute

func (c *Core) sessionPath() string { return filepath.Join(c.dir, "session.pb") }

// client returns an API client of the user with the saved session.
func (c *Core) client(ctx context.Context) (*admin.Client, error) {
	a, err := c.agent()
	if err != nil {
		return nil, err
	}
	cl, err := admin.New(ctx, &admin.Direct{Agent: a, OSUser: osUser})
	if err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(c.sessionPath()); err == nil {
		s := &signv1.Signed{}
		if proto.Unmarshal(b, s) == nil {
			cl.Session = s
		}
	}
	return cl, nil
}

func (c *Core) saveSession(cl *admin.Client) error {
	if cl.Session == nil {
		if err := os.Remove(c.sessionPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := proto.Marshal(cl.Session)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(c.sessionPath(), b, 0o600)
}

// WhoAmI returns the user of this device, its credentials and the session (JSON of
// magrathea.api.v1.WhoAmIResponse).
func (c *Core) WhoAmI() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return "", err
	}
	who, err := cl.WhoAmI(ctx)
	if err != nil {
		return "", appText(err)
	}
	b, err := protojson.Marshal(who)
	return string(b), err
}

// Login logs the owner of this device in: the password and a TOTP code, or a recovery code instead of the code.
func (c *Core) Login(password, totpCode, recoveryCode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	who, err := cl.WhoAmI(ctx)
	if err != nil {
		return err
	}
	cl.Session = nil
	if err := cl.Login(ctx, who.GetLogin(), password, totpCode, recoveryCode); err != nil {
		return err
	}
	c.afterLogin(cl) // plan 68 §4.6
	return c.saveSession(cl)
}

// IdpLoginListener gets the link of a login with an IdP (Kotlin implements it: a Custom Tab opens it).
type IdpLoginListener interface {
	Open(url string)
}

// idpLoginTimeout is the longest login with an IdP (the user types the login at the IdP).
const idpLoginTimeout = 10 * time.Minute

// LoginIdp logs the owner of this device in with the IdP idp (release 0.36, plan 32 section 2.11, question 352): the
// loopback flow of magrathea login -idp; the listener opens the link (a Custom Tab), and the IdP sends the browser back
// to 127.0.0.1 on the phone. It returns after the login, an error, CancelIdpLogin or the timeout.
func (c *Core) LoginIdp(idp string, l IdpLoginListener) error {
	ctx, cancel := context.WithTimeout(context.Background(), idpLoginTimeout)
	c.mu.Lock()
	if c.idpCancel != nil {
		c.idpCancel()
	}
	c.idpCancel = cancel
	c.mu.Unlock()
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	cl.Session = nil
	if err := cl.LoginOidc(ctx, admin.OidcOptions{Idp: idp, Open: func(u string) error {
		return openIdpLink(l, u)
	}}); err != nil {
		return err
	}
	c.afterLogin(cl) // plan 68 §4.6
	return c.saveSession(cl)
}

// openIdpLink gives the link of the node to the listener (S-136, SR-2026-12-05): only an https link or http to the
// loopback (the check of S-59); a compromised node can not open another app with intent: or file: links.
func openIdpLink(l IdpLoginListener, link string) error {
	if !onboard.SafeLink(link) {
		return appError("The login link of the network is not an https link. Ask your admin for a correct link.")
	}
	l.Open(link)
	return nil
}

// CancelIdpLogin stops a running login with an IdP (the user closed the Custom Tab).
func (c *Core) CancelIdpLogin() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.idpCancel != nil {
		c.idpCancel()
		c.idpCancel = nil
	}
}

// StepUp renews the step-up of the session (password and TOTP code).
func (c *Core) StepUp(password, totpCode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	if err := cl.StepUp(ctx, password, totpCode); err != nil {
		return err
	}
	return c.saveSession(cl)
}

// Logout ends the session.
func (c *Core) Logout() error {
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	if err := cl.Logout(ctx); err != nil {
		return err
	}
	c.CloseWebGUI() // plan 46 §3.6: the session ended
	return c.saveSession(cl)
}

// totpAccount is the result of NewTOTP (JSON).
type totpAccount struct {
	Secret string `json:"secret"` // base32, for the manual entry
	URI    string `json:"uri"`    // otpauth://, for the QR code or the link to the authenticator app
}

// NewTOTP makes a new TOTP secret for SetCredentials (setup or totp). The core keeps it until SetCredentials.
func (c *Core) NewTOTP() (string, error) {
	seed, err := credential.NewTOTPSeed(rand.Reader)
	if err != nil {
		return "", err
	}
	account := osUser
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	if cl, err := c.client(ctx); err == nil {
		if who, err := cl.WhoAmI(ctx); err == nil && who.GetLogin() != "" {
			account = who.GetLogin()
			if who.GetNetworkName() != "" {
				account += "@" + who.GetNetworkName()
			}
		}
	}
	c.mu.Lock()
	c.totpSeed = seed
	c.mu.Unlock()
	b, _ := json.Marshal(totpAccount{Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed),
		URI: credential.TOTPURI(seed, "Magrathea", account)})
	return string(b), nil
}

// SetCredentials sets the credentials of the user: what is setup (password, TOTP, recovery codes; the first
// credentials need no session), password, totp or recovery. totpCode is a code of the authenticator for the secret
// of NewTOTP (setup, totp). The result is the new recovery codes (JSON list), if made.
func (c *Core) SetCredentials(what, password, totpCode string) (string, error) {
	cr := admin.Credentials{NewRecoveryCodes: what == "setup" || what == "recovery"}
	switch what {
	case "setup", "password", "totp", "recovery":
	default:
		return "", errors.New("mobile: credentials: setup, password, totp or recovery")
	}
	if what == "setup" || what == "password" {
		if len(password) < credential.MinPassword {
			return "", credential.ErrTooWeak
		}
		cr.Password = password
	}
	if what == "setup" || what == "totp" {
		c.mu.Lock()
		cr.TOTPSeed = c.totpSeed
		c.mu.Unlock()
		if cr.TOTPSeed == nil {
			return "", errors.New("mobile: no TOTP secret (NewTOTP)")
		}
		cr.TOTPCode = totpCode
	}
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return "", err
	}
	codes, err := cl.SetCredentials(ctx, cr)
	if err != nil {
		return "", err
	}
	if cr.TOTPSeed != nil {
		c.mu.Lock()
		c.totpSeed = nil
		c.mu.Unlock()
	}
	if codes == nil {
		codes = []string{}
	}
	b, _ := json.Marshal(codes)
	return string(b), nil
}

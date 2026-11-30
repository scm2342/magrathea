package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/qrtext"
	"golang.org/x/term"
	"google.golang.org/protobuf/proto"
)

// sessionFile is the file of the session of this operating-system user (plans/13): $MAGRATHEA_SESSION_FILE, else
// <user cache directory>/magrathea/session.pb. The session is bound to the device and the user; another local
// user can not use it.
func sessionFile() (string, error) {
	if f := os.Getenv("MAGRATHEA_SESSION_FILE"); f != "" {
		return f, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no session file: %w (set MAGRATHEA_SESSION_FILE)", err)
	}
	return filepath.Join(dir, "magrathea", "session.pb"), nil
}

func osUserName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// defaultSocket is the agent socket for local frontends (plans/13).
const defaultSocket = "/run/magrathea-agent/agent.sock"

// openClient returns a client for the device: through the agent socket, or (if this user can read the device key,
// that is the agent user) directly with the key in dir. It loads the session of this operating-system user.
// upSocket returns the agent socket of a running `magrathea up` with the state directory dir, or "".
func upSocket(dir string) string {
	if _, ok := alive(filepath.Join(dir, "run", "up.pid")); !ok {
		return ""
	}
	p := filepath.Join(dir, "run", "agent.sock")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// frontendSocket is the agent socket of a frontend that needs the running agent (exit, settings): the flag, else
// the agent of `magrathea up` of this user, else the agent of the systemd installation.
func frontendSocket(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if s := upSocket(clientDefaultDir()); s != "" {
		return s
	}
	return defaultSocket
}

func openClient(dir, socket string) (*admin.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// With `magrathea up`: its agent (the device key in dir would give an agent object with the paths of the
	// systemd installation: the TUI showed the wrong Nebula).
	if socket == "" {
		socket = upSocket(dir)
	}
	var dev admin.Device
	if _, err := os.ReadFile(filepath.Join(dir, "keys", "signing.key")); err == nil && socket == "" {
		a := agent.New(agent.Options{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err := a.Load(); err != nil {
			return nil, err
		}
		dev = &admin.Direct{Agent: a, OSUser: osUserName()}
	} else {
		if socket == "" {
			socket = defaultSocket
		}
		s, err := admin.DialSocket(ctx, socket)
		if err != nil {
			return nil, fmt.Errorf("agent socket %s: %w (is the agent running, and are you in its group?)", socket, err)
		}
		dev = s
	}
	c, err := admin.New(ctx, dev)
	if err != nil {
		return nil, err
	}
	if f, err := sessionFile(); err == nil {
		if b, err := os.ReadFile(f); err == nil {
			s := &signv1.Signed{}
			if proto.Unmarshal(b, s) == nil {
				c.UseSession(s) // only a session of this device; login writes a new one over it
			}
		}
	}
	return c, nil
}

func saveSession(c *admin.Client) error {
	f, err := sessionFile()
	if err != nil {
		return err
	}
	if c.Session == nil {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	b, err := proto.Marshal(c.Session)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(f, b, 0o600)
}

// oidcLogin is `magrathea login -idp` (release 0.21, plan 32 §11.1): the loopback flow (a listener on 127.0.0.1
// gets the redirect of the browser) or the device grant.
func oidcLogin(c *admin.Client, idp string, stepUp, device, web, noBrowser bool, stdout, stderr io.Writer) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 11*time.Minute)
	defer stop()
	if !stepUp {
		c.Session = nil
	}
	o := admin.OidcOptions{Idp: idp, StepUp: stepUp, Device: device, Web: web,
		Open: func(u string) error {
			fmt.Fprintf(stdout, "Log in at the IdP %s in the browser:\n  %s\n", idp, u)
			if !noBrowser && !web {
				if err := openBrowser(u); err != nil {
					fmt.Fprintf(stderr, "magrathea login: open the link in your browser (%v)\n", err)
				}
			}
			if web {
				fmt.Fprintln(stdout, "Open the link on any device; this command waits until you logged in.")
			}
			return nil
		},
		Show: func(code, uri, complete string) {
			fmt.Fprintf(stdout, "On a device with a browser, open %s and type the code %s", uri, code)
			if complete != "" {
				fmt.Fprintf(stdout, "\n  (or open %s)", complete)
			}
			fmt.Fprintln(stdout, "\nCompare the code with the code at the IdP. Waiting...")
		}}
	if err := c.LoginOidc(ctx, o); err != nil {
		fmt.Fprintf(stderr, "magrathea login: %v\n", err)
		return 1
	}
	if err := saveSession(c); err != nil {
		fmt.Fprintf(stderr, "magrathea login: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Logged in.")
	return 0
}

// printTOTP shows the TOTP account for the authenticator app: in a terminal (tty) also as a QR code; a script or a
// test reads the link and the secret.
func printTOTP(w io.Writer, uri, secret string, tty bool) {
	fmt.Fprintln(w, "Add this account to your authenticator app:")
	if tty {
		if lines, err := qrtext.Lines(uri); err == nil {
			fmt.Fprintln(w, "Scan this QR code, or use the link or the secret:")
			for _, l := range lines {
				fmt.Fprintln(w, "  "+l)
			}
		}
	}
	fmt.Fprintf(w, "  %s\n  secret: %s\n", uri, secret)
}

// prompter reads secrets: from the terminal without echo, else one line each from stdin (automation).
type prompter struct {
	in       *bufio.Reader
	out      io.Writer
	password func() ([]byte, error) // a terminal: reads without echo; nil: no terminal (one line each)
}

func newPrompter(stdin io.Reader, out io.Writer) *prompter {
	p := &prompter{in: bufio.NewReader(stdin), out: out}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		p.password = func() ([]byte, error) { return term.ReadPassword(int(f.Fd())) }
	}
	return p
}

// code reads a TOTP code: also in a terminal with echo (it is valid only once and for 30 s).
func (p *prompter) code(label string) (string, error) {
	fmt.Fprint(p.out, label+": ")
	line, err := p.in.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("%s: %w", strings.ToLower(label), err)
	}
	return strings.TrimSpace(line), nil
}

func (p *prompter) secret(label string) (string, error) {
	fmt.Fprint(p.out, label+": ")
	if p.password != nil {
		b, err := p.password()
		fmt.Fprintln(p.out)
		return string(b), err
	}
	line, err := p.in.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("%s: %w", strings.ToLower(label), err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// newSecret reads a new secret (a new password): from the file, or in a terminal two times (a typing error would
// make it useless), else one line (automation).
func newSecret(p *prompter, file, label string) (string, error) {
	first, err := fromFileOr(p, file, label)
	if err != nil || file != "" || p.password == nil {
		return first, err
	}
	second, err := p.secret("The same " + strings.ToLower(label[:1]) + label[1:] + " again")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two entries are not the same; nothing changed")
	}
	return first, nil
}

func fromFileOr(p *prompter, file, label string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	return p.secret(label)
}

// authMain runs login, logout, whoami and credential.
// authCommand is login, logout, whoami or credential (with its words, for the completion and the check).
func authCommand(cmd string, words ...string) *command {
	c := &command{name: cmd, setup: func(fs *flag.FlagSet, x cmdIO) func() int { return authMain(cmd, fs, x) }}
	for _, w := range words {
		c.subs = append(c.subs, group(w))
	}
	return c
}

func authMain(cmd string, fs *flag.FlagSet, x cmdIO) func() int {
	stdin, stdout, stderr := x.stdin, x.stdout, x.stderr
	dir := fs.String("dir", clientDefaultDir(), "state `dir`ectory of the agent of this device")
	socket := fs.String("socket", "", "agent socket `file` (default "+defaultSocket+"; the key in -dir if this user can read it)")
	login := fs.String("user", "", "login (default: the owner of this device)")
	passFile := fs.String("password-file", "", "read the password from this `file` (automation)")
	recovery := fs.Bool("recovery", false, "log in with a recovery code instead of TOTP")
	stepUp := fs.Bool("step-up", false, "renew the step-up of the current session")
	secretOut := fs.String("totp-secret-out", "", "credential: also write the TOTP secret to this `file` (automation)")
	webauthn := fs.Bool("webauthn", false, "log in with a passkey: in the browser, through the local web GUI (magrathea gui)")
	noBrowser := fs.Bool("no-browser", false, "with -webauthn or -idp: only print the link; do not open the browser")
	idp := fs.String("idp", "", "log in with this OIDC identity `provider` (magrathea admin idp list; with -step-up: a step-up)")
	device := fs.Bool("device", false, "with -idp: the device grant (type a code on another device) instead of the browser")
	web := fs.Bool("web", false, "with -idp: a link for a browser on any device, through the edge (release 0.22)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea %s: %v\n", cmd, err)
			return 1
		}
		c, err := openClient(*dir, *socket)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		p := newPrompter(stdin, stdout)

		switch cmd {
		case "whoami":
			who, err := c.WhoAmI(ctx)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "User: %s (%s), roles: %s\nDevice: %s, operating-system user: %s\n", who.GetLogin(),
				who.GetUserId(), strings.Join(who.GetRoles(), ","), who.GetDeviceId(), who.GetOsUser())
			if s := who.GetSession(); s != nil {
				fmt.Fprintf(stdout, "Session: %s, until %s, step-up until %s\n", s.GetSessionId(),
					time.UnixMilli(s.GetExpiresMs()).Format(time.RFC3339), time.UnixMilli(s.GetStepUpUntilMs()).Format(time.RFC3339))
			} else if !who.GetHasCredentials() {
				fmt.Fprintln(stdout, "No credentials yet: magrathea credential setup")
			} else {
				fmt.Fprintln(stdout, "No session: magrathea login")
			}
			if l := who.GetIdpLapse(); l != "" {
				fmt.Fprintf(stdout, "Your account at the IdP %s lapsed (%s): your devices are off the network until a "+
					"login: magrathea login -idp %s\n", who.GetIdp(), l, who.GetIdp())
			} else if due := who.GetIdpLoginDueMs(); due > 0 && time.Until(time.UnixMilli(due)) < 3*24*time.Hour {
				fmt.Fprintf(stdout, "A login at the IdP %s is due before %s: magrathea login -idp %s\n", who.GetIdp(),
					time.UnixMilli(due).Local().Format(time.DateTime), who.GetIdp())
			}
			if idps := who.GetIdps(); len(idps) > 0 {
				fmt.Fprintf(stdout, "Identity providers: %s (magrathea login -idp <name>)\n", strings.Join(idps, ", "))
			}
			return 0
		case "logout":
			if err := c.Logout(ctx); err != nil {
				return fail(err)
			}
			if err := saveSession(c); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "Logged out.")
			return 0
		case "login":
			if *webauthn {
				return webauthnLogin(c, *noBrowser, stdout, stderr)
			}
			if *idp != "" {
				return oidcLogin(c, *idp, *stepUp, *device, *web, *noBrowser, stdout, stderr)
			}
			password, err := fromFileOr(p, *passFile, "Password")
			if err != nil {
				return fail(err)
			}
			if *stepUp {
				code, err := p.code("TOTP code")
				if err != nil {
					return fail(err)
				}
				if err := c.StepUp(ctx, password, code); err != nil {
					return fail(err)
				}
			} else {
				if *login == "" {
					who, err := c.WhoAmI(ctx)
					if err != nil {
						return fail(err)
					}
					*login = who.GetLogin()
				}
				var code, rc string
				if *recovery {
					rc, err = p.secret("Recovery code")
				} else {
					code, err = p.code("TOTP code")
				}
				if err != nil {
					return fail(err)
				}
				c.Session = nil
				if err := c.Login(ctx, *login, password, code, rc); err != nil {
					return fail(err)
				}
			}
			if err := saveSession(c); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "Logged in.")
			return 0
		case "credential":
			if fs.NArg() != 1 {
				fmt.Fprintln(stderr, "usage: magrathea credential setup|password|totp|recovery [flags]")
				return 2
			}
			var cr admin.Credentials
			what := fs.Arg(0)
			if what == "setup" || what == "password" {
				if cr.Password, err = newSecret(p, *passFile, "New password"); err != nil {
					return fail(err)
				}
				if len(cr.Password) < credential.MinPassword {
					return fail(credential.ErrTooWeak)
				}
			}
			if what == "setup" || what == "totp" {
				if cr.TOTPSeed, err = credential.NewTOTPSeed(rand.Reader); err != nil {
					return fail(err)
				}
				secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(cr.TOTPSeed)
				f, ok := stdout.(*os.File)
				// The account in the authenticator app: <login>@<network> (more networks, more users on one app).
				account := c.OSUser
				if who, err := c.WhoAmI(ctx); err == nil && who.GetLogin() != "" {
					account = who.GetLogin()
					if who.GetNetworkName() != "" {
						account += "@" + who.GetNetworkName()
					}
				}
				printTOTP(stdout, credential.TOTPURI(cr.TOTPSeed, "Magrathea", account), secret,
					ok && term.IsTerminal(int(f.Fd())))
				if *secretOut != "" {
					if err := generation.WriteFileAtomic(*secretOut, []byte(secret+"\n"), 0o600); err != nil {
						return fail(err)
					}
				}
				if cr.TOTPCode, err = p.code("Code from the authenticator"); err != nil {
					return fail(err)
				}
			}
			cr.NewRecoveryCodes = what == "setup" || what == "recovery"
			if what != "setup" && what != "password" && what != "totp" && what != "recovery" {
				fmt.Fprintln(stderr, "usage: magrathea credential setup|password|totp|recovery [flags]")
				return 2
			}
			codes, err := c.SetCredentials(ctx, cr)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "Credentials set.")
			if len(codes) > 0 {
				fmt.Fprintln(stdout, "Recovery codes (each works once; keep them offline):")
				for _, code := range codes {
					fmt.Fprintln(stdout, "  "+code)
				}
			}
			return 0
		}
		return 2
	}
}

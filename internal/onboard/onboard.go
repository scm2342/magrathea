// Package onboard is the guided onboarding (plan 40, ADR-0065): one engine for all frontends. The engine asks one
// question ("What did you get?"), finds the join method, and guides the user to the end. The frontends only show the
// questions and the notices of the engine (the interface UI) and give the answers; the engine has no I/O of its own
// (the interface Env). It never enrolls without the confirmation of the user, and the confirmation always shows the
// fingerprint and whether it is verified.
package onboard

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// Step names a question or a notice of the engine.
type Step string

// The steps (plan 40 §3.1).
const (
	StepInput      Step = "input"       // the invitation or the domain
	StepResolve    Step = "resolve"     // a notice: the engine reads the invitation or asks the domain
	StepNetwork    Step = "network"     // the choice of the network of a domain
	StepMethod     Step = "method"      // the choice of the method (OIDC or access request)
	StepName       Step = "name"        // the name of the device
	StepClaimName  Step = "claim-name"  // the access request: the name of the user (not verified)
	StepClaimEmail Step = "claim-email" // the access request: the e-mail address (not verified)
	StepConfirm    Step = "confirm"     // the confirmation of the network
	StepResume     Step = "resume"      // an access request of an earlier join: continue it or start again
	StepWait       Step = "wait"        // a notice: the login at the IdP or the access request
	StepResult     Step = "result"      // a notice: the result of the enrollment
)

// Choice is one answer of a question with choices.
type Choice struct {
	Value, Label string
}

// Question is a question of the engine. The answer of a question with choices is the Value of one choice.
type Question struct {
	Step    Step
	Text    string
	Choices []Choice
	Default string
	// Detail are the lines of the confirmation (the network, the domain, the fingerprint, the verification).
	Detail []string
	// Optional: an empty answer is permitted (the claimed name and e-mail address).
	Optional bool
}

// DocumentText is a required document of the network: the title (with the version) and the text.
type DocumentText struct {
	Title, Text string
}

// Notice is a message of the engine without an answer.
type Notice struct {
	Step Step
	Text string
	URL  string // StepWait: the link to open (OIDC), or the page for the code (device grant)
	Code string // StepWait: the code of the device grant or the verification code of an access request
}

// cleanUI gives the frontend only texts without control characters (S-54): the network name, the domain, the name
// of the IdP and the display names come from the network or the web site, and an escape sequence or a new line in a
// terminal could forge a line of the confirmation (the fingerprint). The values of the answers stay the same.
type cleanUI struct{ UI }

func (c cleanUI) Ask(ctx context.Context, q Question) (string, error) {
	q.Text, q.Default = textsafe.Clean(q.Text), textsafe.Clean(q.Default)
	q.Detail = slices.Clone(q.Detail)
	for i := range q.Detail {
		q.Detail[i] = textsafe.Clean(q.Detail[i])
	}
	q.Choices = slices.Clone(q.Choices)
	for i := range q.Choices {
		q.Choices[i].Label = textsafe.Clean(q.Choices[i].Label)
	}
	return c.UI.Ask(ctx, q)
}

func (c cleanUI) Tell(n Notice) {
	n.Text, n.URL, n.Code = textsafe.Clean(n.Text), textsafe.Clean(n.URL), textsafe.Clean(n.Code)
	if n.URL != "" && !SafeLink(n.URL) {
		// S-59: a frontend opens the link (Android by itself): only a web page.
		n.Text += " (the link of the network is not an https link: it is not shown)"
		n.URL = ""
	}
	c.UI.Tell(n)
}

// SafeLink reports whether a link of the network may open: https, or http to this host (the loopback callback).
func SafeLink(link string) bool {
	u, err := url.Parse(link)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

// UI is the frontend: it asks the user and shows the notices.
type UI interface {
	Ask(ctx context.Context, q Question) (string, error)
	Tell(n Notice)
}

// Method is a join method.
type Method string

// The join methods.
const (
	MethodToken   Method = "token"
	MethodOidc    Method = "oidc"
	MethodRequest Method = "request"
)

// Network is a network of a domain (the discovery, plan 32 §5.1).
type Network struct {
	Network, Display, Descriptor, Edge string
	Methods                            []string
}

// Confirm is what the enrollment shows for the confirmation (after the check of the manifest chain).
type Confirm struct {
	NetworkName string
	Fingerprint []byte
	RootKey     []byte // the offline root that confirmed the node; nil: none
	Endpoints   []string
	Idp         string
	Request     bool
}

// Enrollment is the enrollment that the engine asks Env.Enroll for.
type Enrollment struct {
	Text       string // the descriptor (MGJ1 text or join link)
	Name       string
	Method     Method
	Idp        string // MethodOidc: the IdP (empty: the IdP of the descriptor)
	Web        bool   // MethodOidc: the login through the edge (a link for a browser on any device)
	Device     bool   // MethodOidc: the device grant (a code for another device)
	ClaimName  string // MethodRequest
	ClaimEmail string // MethodRequest
	// AcceptDocuments: MethodRequest: accept the required documents of the network (Callbacks.Documents tells it).
	AcceptDocuments bool
}

// PendingRequest is an access request of an earlier run that waits for an approver.
type PendingRequest struct {
	Code    string // the verification code
	Network string // the name of the network
	Expires time.Time
}

// Callbacks are the functions of the engine that Env.Enroll calls.
type Callbacks struct {
	// Confirm asks the user; false: no enrollment.
	Confirm func(Confirm) bool
	// Open: the link of the IdP (OIDC loopback or web).
	Open func(url string)
	// DeviceCode: the code of the device grant and its page.
	DeviceCode func(code, uri, complete string)
	// RequestCode: the verification code of an access request.
	RequestCode func(code, requestID string, expires time.Time)
	// Documents: the required documents of the network before an access request, and whether the request accepts
	// them (Enrollment.AcceptDocuments).
	Documents func(docs []DocumentText, accepted bool)
}

// Result is the result of the enrollment.
type Result struct {
	DeviceID, Name, State, VerificationCode string
}

// Env is the I/O of the engine: the frontend gives it.
type Env struct {
	// ReadFile reads a join file (nil: no files; the input is never a file).
	ReadFile func(name string) ([]byte, error)
	// Discover returns the networks of a domain (domain or domain/network).
	Discover func(ctx context.Context, arg string) ([]Network, error)
	// Enroll verifies the descriptor against the manifest chain, calls Confirm, makes the keys and enrolls.
	Enroll func(ctx context.Context, e Enrollment, cb Callbacks) (Result, error)
	// Pending reports an access request that waits from an earlier run (question 276; nil: none); Resume continues it
	// until an approver decided; Abandon removes it on this device (S-52; may be nil).
	Pending func() (PendingRequest, bool)
	Resume  func(ctx context.Context) (Result, error)
	Abandon func()
}

// Options are the settings of a run.
type Options struct {
	Input   string // the invitation or the domain; empty: ask
	Name    string // the default name of the device
	Browser bool   // the frontend can open a browser on this device (OIDC loopback)
	// PreferWeb: with an edge, the login through the edge first, also when the frontend can open a browser (Android,
	// question 272: the redirect URI of the edge; no local listener).
	PreferWeb   bool
	Fingerprint []byte // the expected fingerprint (from the admin); then the confirmation says "verified"
	// The method of the command line (magrathea join -idp|-device|-web|-request through the agent; release 0.44):
	// empty: the engine asks, or takes the only method of the invitation. The node refuses a method that the network
	// does not offer.
	Method     Method
	Idp        string  // MethodOidc: the IdP (empty: the IdP of the invitation)
	Web        bool    // MethodOidc: the login through the edge
	Device     bool    // MethodOidc: the device grant
	ClaimName  *string // MethodRequest: set: no question
	ClaimEmail *string // MethodRequest: set: no question
	// AcceptDocuments: MethodRequest: accept the required documents of the network; else they wait for the user
	// (magrathea consent list after the approval).
	AcceptDocuments bool
}

// ErrCancelled: the user did not confirm, or cancelled a question.
var ErrCancelled = errors.New("onboard: cancelled")

// Kind is the kind of an input.
type Kind int

// The kinds of input.
const (
	KindUnknown Kind = iota
	KindText         // MGJ1:…
	KindLink         // https://…/j#v1.… (a join link with a descriptor)
	KindInvite       // https://<edge>/n/<network>/j (an invitation without a token)
	KindDomain       // example.org or example.org/<network>
	KindFile         // a join file
)

var (
	domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)?$`)
	inviteRE = regexp.MustCompile(`^/n/([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)/j/?$`)
)

// Classify finds the kind of an input. isFile reports whether a name is a file (nil: never).
func Classify(input string, isFile func(string) bool) Kind {
	s := strings.TrimSpace(input)
	switch {
	case strings.HasPrefix(s, joindesc.TextPrefix):
		return KindText
	case strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil {
			return KindUnknown
		}
		if u.Fragment != "" {
			return KindLink
		}
		if inviteRE.MatchString(u.Path) && domainRE.MatchString(strings.ToLower(u.Hostname())) {
			return KindInvite
		}
		return KindUnknown
	case isFile != nil && isFile(s):
		return KindFile
	case domainRE.MatchString(strings.ToLower(s)):
		return KindDomain
	}
	return KindUnknown
}

// offer is the resolved input: the descriptor and what the network offers.
type offer struct {
	text, domain, edge string
	d                  *signv1.Descriptor
	token              bool
	methods            []Method
}

// Run runs the guided onboarding to the end.
func Run(ctx context.Context, ui UI, env Env, o Options) (Result, error) {
	ui = cleanUI{ui} // S-54: the texts of a network reach a terminal
	// Question 276: an access request of an earlier run continues (the app stopped while it waited). S-52: the user
	// sees the network and selects "continue" or "start again" (the request then ends on this device).
	if env.Pending != nil && env.Resume != nil && o.Input == "" {
		if p, ok := env.Pending(); ok {
			a, err := ui.Ask(ctx, Question{Step: StepResume, Text: TextResume, Default: "continue",
				Detail: []string{"Network:      " + p.Network, "Ends:         " + p.Expires.Local().Format("2006-01-02 15:04")},
				Choices: []Choice{{Value: "continue", Label: "Continue the request"},
					{Value: "again", Label: "Start again (this device stops the request)"}}})
			if err != nil {
				return Result{}, err
			}
			if a == "again" {
				if env.Abandon != nil {
					env.Abandon()
				}
				return runNew(ctx, ui, env, o)
			}
			ui.Tell(Notice{Step: StepWait, Text: fmt.Sprintf(TextRequestCode,
				p.Expires.Local().Format("2006-01-02 15:04")), Code: p.Code})
			r, err := env.Resume(ctx)
			switch {
			case err == nil:
				ui.Tell(Notice{Step: StepResult, Text: ResultText(r), Code: r.VerificationCode})
				return r, nil
			case ctx.Err() != nil:
				return Result{}, err
			default:
				ui.Tell(Notice{Step: StepResolve, Text: fmt.Sprintf(TextResumeEnded, err)})
			}
		}
	}
	return runNew(ctx, ui, env, o)
}

// runNew is a guided onboarding from the input (no access request continues).
func runNew(ctx context.Context, ui UI, env Env, o Options) (Result, error) {
	var of *offer
	input := o.Input
	for of == nil {
		if input == "" {
			a, err := ui.Ask(ctx, Question{Step: StepInput, Text: TextInput})
			if err != nil {
				return Result{}, err
			}
			input = strings.TrimSpace(a)
			if input == "" {
				continue
			}
		}
		var err error
		of, err = resolve(ctx, ui, env, input)
		if err != nil {
			if errors.Is(err, ErrCancelled) || ctx.Err() != nil {
				return Result{}, err
			}
			if o.Input != "" {
				return Result{}, err // an input of the command line: no second try
			}
			ui.Tell(Notice{Step: StepResolve, Text: fmt.Sprintf("This is not a valid invitation (%v). Try again.", err)})
			input = ""
		}
	}
	e := Enrollment{Text: of.text, AcceptDocuments: o.AcceptDocuments}
	switch {
	case o.Method != "" && o.Method != MethodOidc && o.Method != MethodRequest:
		return Result{}, fmt.Errorf("no method %q", o.Method)
	case o.Method != "" && of.token:
		return Result{}, errors.New("this invitation has a token: join without -idp, -device, -web and -request")
	case o.Method != "":
		e.Method = o.Method
	default:
		m, err := chooseMethod(ctx, ui, of)
		if err != nil {
			return Result{}, err
		}
		e.Method = m
	}
	name, err := askName(ctx, ui, o.Name)
	if err != nil {
		return Result{}, err
	}
	e.Name = name
	switch e.Method {
	case MethodRequest:
		if o.ClaimName != nil {
			e.ClaimName = *o.ClaimName
		} else if e.ClaimName, err = ui.Ask(ctx, Question{Step: StepClaimName, Text: TextClaimName, Optional: true}); err != nil {
			return Result{}, err
		}
		if o.ClaimEmail != nil {
			e.ClaimEmail = *o.ClaimEmail
		} else if e.ClaimEmail, err = ui.Ask(ctx, Question{Step: StepClaimEmail, Text: TextClaimEmail, Optional: true}); err != nil {
			return Result{}, err
		}
	case MethodOidc:
		e.Idp = o.Idp
		// The login (plan 40 §3.3): the browser of this device; else through the edge, a link for any browser; else
		// the device grant. The flags of the command line come first.
		switch {
		case o.Web:
			e.Web = true
		case o.Device:
			e.Device = true
		case o.PreferWeb && of.edge != "":
			e.Web = true
		case o.Browser:
		case of.edge != "":
			e.Web = true
		default:
			e.Device = true
		}
	}
	confirmErr := error(nil)
	cb := Callbacks{
		Confirm: func(c Confirm) bool {
			ok, err := confirm(ctx, ui, of, c, o.Fingerprint)
			confirmErr = err
			return ok
		},
		Open: func(u string) {
			ui.Tell(Notice{Step: StepWait, Text: TextLogin, URL: u})
		},
		DeviceCode: func(code, uri, complete string) {
			link := uri
			if complete != "" {
				link = complete
			}
			ui.Tell(Notice{Step: StepWait, Text: fmt.Sprintf(TextDeviceCode, uri), URL: link, Code: code})
		},
		RequestCode: func(code, id string, expires time.Time) {
			ui.Tell(Notice{Step: StepWait, Text: fmt.Sprintf(TextRequestCode, expires.Local().Format("2006-01-02 15:04")),
				Code: code})
		},
		Documents: func(docs []DocumentText, accepted bool) {
			text := TextDocumentsLater
			var titles []string
			for _, d := range docs {
				titles = append(titles, d.Title)
				if accepted { // S-295: the device accepts only texts that the command shows, line by line (cleanUI)
					ui.Tell(Notice{Step: StepWait, Text: d.Title + ":"})
					for _, l := range strings.Split(d.Text, "\n") {
						ui.Tell(Notice{Step: StepWait, Text: l})
					}
				}
			}
			if accepted {
				text = TextDocumentsAccepted
			}
			ui.Tell(Notice{Step: StepWait, Text: fmt.Sprintf(text, strings.Join(titles, ", "))})
		},
	}
	ui.Tell(Notice{Step: StepResolve, Text: TextChain})
	r, err := env.Enroll(ctx, e, cb)
	if confirmErr != nil {
		return Result{}, confirmErr
	}
	if err != nil {
		return Result{}, err
	}
	if r.Name == "" {
		r.Name = e.Name
	}
	ui.Tell(Notice{Step: StepResult, Text: ResultText(r), Code: r.VerificationCode})
	return r, nil
}

// resolve reads the input: a descriptor (text, link, file), or the discovery of a domain or of an invitation link.
func resolve(ctx context.Context, ui UI, env Env, input string) (*offer, error) {
	isFile := func(string) bool { return false }
	if env.ReadFile != nil {
		isFile = func(name string) bool {
			if strings.ContainsAny(name, "\n") || domainRE.MatchString(strings.ToLower(name)) {
				return false
			}
			_, err := env.ReadFile(name)
			return err == nil
		}
	}
	text := input
	of := &offer{}
	switch Classify(input, isFile) {
	case KindText, KindLink:
	case KindFile:
		b, err := env.ReadFile(input)
		if err != nil {
			return nil, err
		}
		text = strings.TrimSpace(string(b))
	case KindDomain, KindInvite:
		arg := input
		if Classify(input, nil) == KindInvite {
			u, _ := url.Parse(input)
			arg = strings.ToLower(u.Hostname()) + "/" + inviteRE.FindStringSubmatch(u.Path)[1]
		}
		if env.Discover == nil {
			return nil, errors.New("this client can not ask a domain")
		}
		ui.Tell(Notice{Step: StepResolve, Text: fmt.Sprintf(TextDiscover, arg)})
		nets, err := env.Discover(ctx, arg)
		if err != nil {
			return nil, err
		}
		n, err := chooseNetwork(ctx, ui, nets)
		if err != nil {
			return nil, err
		}
		text, of.domain, of.edge = n.Descriptor, strings.SplitN(arg, "/", 2)[0], n.Edge
		for _, m := range n.Methods {
			if m == string(MethodOidc) || m == string(MethodRequest) {
				of.methods = append(of.methods, Method(m))
			}
		}
	default:
		if env.ReadFile != nil && looksLikePath(input) {
			if _, err := env.ReadFile(input); err != nil {
				return nil, fmt.Errorf("the join file %s: %w", input, err)
			}
		}
		return nil, errors.New("give the MGJ1 text, the join link, the join file or the domain of your organization")
	}
	sd, err := joindesc.Parse(text)
	if err != nil {
		return nil, err
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		return nil, err
	}
	of.text, of.d = text, d
	of.token = sd.GetToken() != "" || d.GetToken() != ""
	if of.token {
		of.methods = []Method{MethodToken}
	} else if of.domain == "" && d.GetOidcDisplay() != "" {
		of.methods = []Method{MethodOidc} // a descriptor without a token and without the discovery: its IdP
	}
	if len(of.methods) == 0 {
		return nil, errors.New("the network offers no way to join for this invitation (no token, no IdP, no access requests): ask your IT")
	}
	return of, nil
}

// looksLikePath reports whether an input is probably the name of a file (for a clear error when it can not be read).
func looksLikePath(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "~") ||
		strings.HasSuffix(s, ".mgjoin")
}

// chooseNetwork asks for the network when the domain has more than one.
func chooseNetwork(ctx context.Context, ui UI, nets []Network) (Network, error) {
	switch len(nets) {
	case 0:
		return Network{}, errors.New("the domain has no network")
	case 1:
		return nets[0], nil
	}
	q := Question{Step: StepNetwork, Text: TextNetwork, Default: nets[0].Network}
	for _, n := range nets {
		label := n.Network
		if n.Display != "" && n.Display != n.Network {
			label = n.Display + " (" + n.Network + ")"
		}
		q.Choices = append(q.Choices, Choice{Value: n.Network, Label: label})
	}
	a, err := ui.Ask(ctx, q)
	if err != nil {
		return Network{}, err
	}
	for _, n := range nets {
		if n.Network == a {
			return n, nil
		}
	}
	return Network{}, fmt.Errorf("no network %q", a)
}

// chooseMethod asks only when the network offers OIDC and the access request: the login first.
func chooseMethod(ctx context.Context, ui UI, of *offer) (Method, error) {
	if len(of.methods) == 1 {
		return of.methods[0], nil
	}
	idp := of.d.GetOidcDisplay()
	if idp == "" {
		idp = "your organization"
	}
	q := Question{Step: StepMethod, Text: TextMethod, Default: string(MethodOidc)}
	for _, m := range []Method{MethodOidc, MethodRequest} {
		label := "Ask for access (an administrator decides)"
		if m == MethodOidc {
			label = "Log in with " + idp
		}
		q.Choices = append(q.Choices, Choice{Value: string(m), Label: label})
	}
	a, err := ui.Ask(ctx, q)
	if err != nil {
		return "", err
	}
	if a != string(MethodOidc) && a != string(MethodRequest) {
		return "", fmt.Errorf("no method %q", a)
	}
	return Method(a), nil
}

// nameRE is a DNS label (the name of a device).
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// askName asks for the name of the device until it is a DNS label.
func askName(ctx context.Context, ui UI, def string) (string, error) {
	text := TextName
	for {
		a, err := ui.Ask(ctx, Question{Step: StepName, Text: text, Default: def})
		if err != nil {
			return "", err
		}
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			a = def
		}
		if nameRE.MatchString(a) {
			return a, nil
		}
		text = TextNameAgain
	}
}

// confirm shows the network and asks the user (plan 32 §5.1, §5.5): always the fingerprint, and whether it is
// verified.
func confirm(ctx context.Context, ui UI, of *offer, c Confirm, want []byte) (bool, error) {
	if want != nil && hex.EncodeToString(want) != hex.EncodeToString(c.Fingerprint) {
		return false, fmt.Errorf("the network has the fingerprint %s, not the expected %s", Fingerprint(c.Fingerprint),
			Fingerprint(want))
	}
	detail := []string{"Network:      " + c.NetworkName}
	if of.domain != "" {
		detail = append(detail, "Domain:       "+of.domain)
	}
	detail = append(detail, "Fingerprint:  "+Fingerprint(c.Fingerprint))
	switch {
	case want != nil:
		detail = append(detail, "Verified:     yes (the fingerprint that you gave)")
	case of.domain != "":
		detail = append(detail, "Verified:     no: the invitation came from the web site of "+of.domain+
			". Compare the fingerprint with your IT before you continue")
	case of.token:
		// The invitation has a secret of the network (a token): it came from the administrator (plan 40 §3.1).
		detail = append(detail, "Verified:     from your invitation (it has a secret of the network)")
	default:
		// S-51: a public invitation without a token (a QR code, a link, a text) can come from anybody.
		detail = append(detail, "Verified:     no (an invitation without a secret). Compare the fingerprint with "+
			"your IT before you continue")
	}
	if c.RootKey != nil {
		detail = append(detail, "Offline root: "+hex.EncodeToString(c.RootKey)+" (the root confirmed the node)")
	} else {
		detail = append(detail, "Offline root: none (compare the fingerprint with the administrator)")
	}
	switch {
	case c.Request:
		detail = append(detail, "Access:       a request; an administrator of the network decides")
	case c.Idp != "":
		detail = append(detail, "Login:        at "+c.Idp+" (the enrollment with your account)")
	}
	a, err := ui.Ask(ctx, Question{Step: StepConfirm, Text: TextConfirm, Detail: detail, Default: "no",
		Choices: []Choice{{Value: "yes", Label: "Join"}, {Value: "no", Label: "Cancel"}}})
	if err != nil {
		return false, err
	}
	if a != "yes" {
		return false, ErrCancelled
	}
	return true, nil
}

// Fingerprint formats a fingerprint in groups of 4 hex digits.
func Fingerprint(fp []byte) string {
	h := hex.EncodeToString(fp)
	var parts []string
	for len(h) > 4 {
		parts = append(parts, h[:4])
		h = h[4:]
	}
	return strings.Join(append(parts, h), " ")
}

// ResultText says in one sentence what occurs next.
func ResultText(r Result) string {
	switch r.State {
	case "active":
		return fmt.Sprintf("The device %s joined the network.", r.Name)
	case "auto_restricted", "auto-restricted":
		return fmt.Sprintf("The device %s joined with restricted access until an administrator approves it. "+
			"Verification code: %s", r.Name, r.VerificationCode)
	case "pending", "requested", "quarantined":
		return fmt.Sprintf("The device %s waits for an administrator. Tell the administrator the verification code %s.",
			r.Name, r.VerificationCode)
	}
	return fmt.Sprintf("The device %s is enrolled (state %s).", r.Name, r.State)
}

// The texts of the engine (one text for each step; the frontends do not change them).
const (
	TextInput       = "Scan the QR code, or enter the invitation (MGJ1 text, join link, join file) or the domain of your organization"
	TextDiscover    = "Asking %s for its networks..."
	TextNetwork     = "The domain has more than one network. Which network?"
	TextMethod      = "How do you want to join?"
	TextName        = "The name of this device"
	TextNameAgain   = "The name must be a DNS label (a to z, 0 to 9 and -, at most 63 characters). The name of this device"
	TextClaimName   = "Your name, for the administrator (not verified; can be empty)"
	TextClaimEmail  = "Your e-mail address, for the administrator (not verified; can be empty)"
	TextChain       = "Checking the network..."
	TextConfirm     = "Join this network?"
	TextResume      = "Your access request of an earlier join still waits. Continue it?"
	TextResumeEnded = "The access request of an earlier join ended (%v). Start again."
	TextLogin       = "Log in at the IdP in the browser."
	// TextDocumentsAccepted and TextDocumentsLater: the required documents of the network before an access request.
	TextDocumentsAccepted = "The network asks you to accept these documents: %s. Accepted (-accept-documents)."
	TextDocumentsLater    = "The network asks you to accept these documents: %s. Not accepted: read and accept " +
		"them after the approval (magrathea consent list)."
	TextDeviceCode  = "On a device with a browser, open %s and type the code. Compare the code with the code at the IdP."
	TextRequestCode = "Your access request is sent. Tell an administrator this verification code through another channel " +
		"(for example, by phone). The request ends at %s."
)

//go:build !magrathea_agent

package main

// magrathea admin idp … and admin user idp (release 0.21, plan 32 §11.1).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/identity/rules"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// idpAdmin is admin idp list|show|put|remove.
func idpAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var spec admin.IdpSpec
		clients := map[string]*string{}
		secrets := map[string]*string{}
		set := map[string]*string{}
		if verb == "put" {
			fs.StringVar(&spec.Name, "name", "", "the name of the IdP (a DNS label; magrathea login -idp <name>)")
			fs.StringVar(&spec.Issuer, "issuer", "", "the issuer URL (https; a change keeps the value)")
			fs.StringVar(&spec.KeyClaim, "key-claim", "", "the claim of the user key (default sub)")
			fs.StringVar(&spec.LoginClaim, "login-claim", "", "the claim of the login (default preferred_username)")
			fs.StringVar(&spec.Coupling, "coupling", "", "account (default), session or login-only (plan 32)")
			fs.BoolVar(&spec.InsecureHTTP, "insecure-http", false, "permit an issuer over plain HTTP: only for tests")
			for _, k := range []string{"browser", "device", "web"} {
				clients[k] = fs.String(k+"-client", "", "the client `ID` of the kind "+k+" at the IdP")
				secrets[k] = fs.String(k+"-secret-file", "", "the secret of the client "+k+" (a confidential client), from this `file`")
			}
			for _, f := range idpSettingFlags {
				set[f.name] = fs.String(f.name, "", f.usage)
			}
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				list, err := c.ListIdps(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Fprintln(stdout, "No identity providers.")
				}
				for _, i := range list {
					var kinds []string
					for _, cl := range i.GetClients() {
						kinds = append(kinds, cl.GetKind())
					}
					fmt.Fprintf(stdout, "%-16s %s (clients %s, coupling %s, %d users)\n", i.GetName(), i.GetIssuer(),
						strings.Join(kinds, ","), i.GetCoupling(), i.GetUsers())
				}
				return nil
			case "show", "remove":
				if len(args) != 1 {
					return errUsage
				}
				i, err := c.Idp(ctx, args[0])
				if err != nil {
					return err
				}
				if i == nil {
					return fmt.Errorf("no IdP %s", args[0])
				}
				if verb == "show" {
					fmt.Fprint(stdout, admin.IdpText(i))
					return nil
				}
				return appliedTo(stdout)(c.Submit(ctx, admin.RemoveIdpOp(i.GetId())))
			}
			if len(args) != 0 || spec.Name == "" {
				return errUsage
			}
			var err error
			for _, k := range []string{"browser", "device", "web"} {
				if *clients[k] == "" {
					if *secrets[k] != "" {
						return fmt.Errorf("-%s-secret-file needs -%s-client", k, k)
					}
					continue
				}
				cl := admin.IdpClientSpec{Kind: k, ClientID: *clients[k]}
				if f := *secrets[k]; f != "" {
					b, err := os.ReadFile(f)
					if err != nil {
						return err
					}
					cl.Secret = strings.TrimSpace(string(b))
				}
				spec.Clients = append(spec.Clients, cl)
			}
			if spec.Settings, err = idpSettingsFrom(ctx, c, spec.Name, set); err != nil {
				return err
			}
			op, err := c.PutIdpOp(ctx, spec)
			if err != nil {
				return err
			}
			if op.GetIssuer() == "" {
				return fmt.Errorf("a new IdP needs -issuer")
			}
			if err := appliedTo(stdout)(c.Submit(ctx, admin.Op(op))); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Register the redirect URI %s at the IdP for the client browser (any port).\n",
				admin.LoopbackRedirect)
			return nil
		}
	}
}

// idpDescriptor is admin idp descriptor <name>: a join descriptor without a token for the enrollment with the IdP.
func idpDescriptor(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		valid := fs.Duration("valid", 365*24*time.Hour, "the validity of the descriptor (at most 3 years)")
		out := fs.String("out", "", "write the descriptor (the join file) to this `file`")
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			text, err := st.c.IdpDescriptor(st.ctx, fs.Arg(0), *valid)
			if err != nil {
				return err
			}
			if *out != "" {
				if err := os.WriteFile(*out, []byte(text+"\n"), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(x.stdout, "The join file is %s (not a secret: each user of the IdP can use it).\n", *out)
				return nil
			}
			fmt.Fprintln(x.stdout, text)
			return nil
		}
	}
}

// adminUserIdp is admin user idp <login> [<idp> <key>]: the account of the IdP of the user, or (without the IdP)
// no account.
func adminUserIdp(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			args := fs.Args()
			if len(args) != 1 && len(args) != 3 {
				return errUsage
			}
			idp, key := "", ""
			if len(args) == 3 {
				idp, key = args[1], args[2]
			}
			op, err := st.c.LinkUserIdpOp(st.ctx, args[0], idp, key)
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// idpRules is admin idp rules show|set|test (plan 32 §7.4).
func idpRules(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var idp, claimsFile, login *string
		if verb == "test" {
			idp = fs.String("idp", "", "the IdP of the claims")
			claimsFile = fs.String("claims", "", "the claims of an ID token: a JSON object in this `file`")
			login = fs.String("login", "", "user.login for the rules")
		}
		return func() error {
			args := fs.Args()
			switch verb {
			case "show":
				if len(args) != 0 {
					return errUsage
				}
				text, err := st.c.IdentityRules(st.ctx)
				if err != nil {
					return err
				}
				if text == "" {
					fmt.Fprintln(x.stdout, "# No identity rules: no user can enroll with OIDC.")
				}
				fmt.Fprint(x.stdout, text)
				return nil
			case "set":
				if len(args) != 1 {
					return errUsage
				}
				b, err := os.ReadFile(args[0])
				if err != nil {
					return err
				}
				if _, err := compileRules(string(b)); err != nil && rules.Available { // the node checks them too
					return err
				}
				return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetIdentityRules{Text: string(b)})))
			}
			// test: local, without the network (this binary needs CEL).
			if len(args) != 1 || *idp == "" || *claimsFile == "" {
				return errUsage
			}
			b, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			c, err := compileRules(string(b))
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(*claimsFile)
			if err != nil {
				return err
			}
			var claims map[string]any
			if err := json.Unmarshal(raw, &claims); err != nil {
				return fmt.Errorf("%s: %w", *claimsFile, err)
			}
			r, _ := identity.Parse(string(b))
			kept, warn := rules.Keep(r, *idp, claims)
			res := c.Evaluate(*idp, kept, rules.User{Login: *login, Kind: "oidc"}, 0)
			out := x.stdout
			for _, w := range warn {
				fmt.Fprintln(out, "warning:", w)
			}
			for _, e := range res.Errors {
				fmt.Fprintln(out, "error:", e)
			}
			if res.Denied {
				fmt.Fprintln(out, "denied")
				return nil
			}
			fmt.Fprintf(out, "groups: %s\n", dashJoin(res.Groups))
			if len(res.Approve) > 0 {
				fmt.Fprintf(out, "  (the first membership is a proposal: %s)\n", strings.Join(res.Approve, ", "))
			}
			fmt.Fprintf(out, "groups from the IdP: %s\n", dashJoin(res.IdpGroups))
			if e := res.Enroll; e != nil {
				fmt.Fprintf(out, "enroll: mode %s, profile %s (line %d)\n", e.Mode, dashText(e.Profile), e.Line)
			} else {
				fmt.Fprintln(out, "enroll: no rule matches (the user can not enroll)")
			}
			return nil
		}
	}
}

func compileRules(text string) (*rules.Compiled, error) {
	r, err := identity.Parse(text)
	if err != nil {
		return nil, err
	}
	return rules.Compile(r)
}

func dashJoin(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return strings.Join(l, ", ")
}

func dashText(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// idpSettingFlags are the flags of the liveness settings of admin idp put (plan 32 §2.9).
var idpSettingFlags = []struct{ name, usage string }{
	{"refresh-interval", "the refresh of the refresh token of each user (default 1h, at least 5m)"},
	{"browser-max-age", "a browser login of each user at least this often (default 720h; off: none)"},
	{"auth-max-age", "the maximum age of auth_time (default off)"},
	{"unreachable-grace", "the users lapse after the IdP did not answer for this time (default 24h; or unlimited)"},
	{"unreachable-resume", "auto (default: the next refresh resumes) or login"},
	{"mass-refusal-percent", "more refusals in an hour stop the lapses (default 20)"},
	{"mass-refusal-min", "the minimum number of refused users for the brake (default 5)"},
	{"logout-effect", "sessions (default) or devices (the coupling session sets devices)"},
	{"max-idp-groups", "the groups that a user gets from the IdP (default 16)"},
	{"scim-mass-percent", "SCIM: more deactivations in the window are held for a human (default 10, release 0.23)"},
	{"scim-mass-min", "SCIM: the minimum number of deactivations for the brake (default 20)"},
	{"scim-mass-window", "SCIM: the window of the mass brake (default 1h)"},
}

// idpSettingsFrom returns the settings of the IdP with the given flags (nil: no flag, the settings stay).
func idpSettingsFrom(ctx context.Context, c *admin.Client, name string, set map[string]*string) (*raftv1.IdpSettings, error) {
	given := false
	for _, v := range set {
		given = given || *v != ""
	}
	if !given {
		return nil, nil
	}
	s := &raftv1.IdpSettings{}
	if old, err := c.Idp(ctx, name); err != nil {
		return nil, err
	} else if old != nil {
		s = proto.Clone(old.GetSettings()).(*raftv1.IdpSettings)
	}
	dur := func(flag string, special map[string]int64, to *int64) error {
		v := *set[flag]
		if v == "" {
			return nil
		}
		if n, ok := special[v]; ok {
			*to = n
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("-%s %q: a duration", flag, v)
		}
		*to = d.Milliseconds()
		return nil
	}
	num := func(flag string, to *uint32) error {
		v := *set[flag]
		if v == "" {
			return nil
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("-%s %q: a number", flag, v)
		}
		*to = uint32(n)
		return nil
	}
	for _, err := range []error{
		dur("refresh-interval", nil, &s.RefreshIntervalMs),
		dur("browser-max-age", map[string]int64{"off": -1}, &s.BrowserMaxAgeMs),
		dur("auth-max-age", map[string]int64{"off": 0}, &s.AuthMaxAgeMs),
		dur("unreachable-grace", map[string]int64{"unlimited": -1}, &s.UnreachableGraceMs),
		num("mass-refusal-percent", &s.MassRefusalPercent),
		num("mass-refusal-min", &s.MassRefusalMin),
		num("max-idp-groups", &s.MaxIdpGroups),
		num("scim-mass-percent", &s.ScimMassPercent),
		num("scim-mass-min", &s.ScimMassMin),
		dur("scim-mass-window", nil, &s.ScimMassWindowMs),
	} {
		if err != nil {
			return nil, err
		}
	}
	if v := *set["unreachable-resume"]; v != "" {
		s.UnreachableResume = v
	}
	if v := *set["logout-effect"]; v != "" {
		s.LogoutEffect = v
	}
	return s, nil
}

// idpGroups is admin idp candidates|memberships|membership approve|reject and admin group idp (plan 32 §11.6).
func idpGroups(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		approve := new(bool)
		if noun == "group" {
			approve = fs.Bool("approve", false, "a group with critical access: each membership from the IdP (claims or SCIM) is a proposal for an approver (release 0.23)")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch {
			case noun == "group":
				if len(args) != 1 && len(args) != 3 {
					return errUsage
				}
				idp, value := "", ""
				if len(args) == 3 {
					idp, value = args[1], args[2]
				}
				op, err := c.GroupIdpOp(ctx, args[0], idp, value)
				if err != nil {
					return err
				}
				op.Approve = *approve
				return appliedTo(out)(c.Submit(ctx, admin.Op(op)))
			case verb == "candidates":
				if len(args) != 1 {
					return errUsage
				}
				l, err := c.IdpGroups(ctx, args[0])
				if err != nil {
					return err
				}
				for _, g := range l.GetGroups() {
					fmt.Fprintf(out, "group %-20s %-30s %d users\n", g.GetGroup(), textsafe.Clean(g.GetValue()), g.GetUsers())
				}
				if len(l.GetCandidates()) == 0 {
					fmt.Fprintln(out, "No candidates.")
				}
				for _, v := range l.GetCandidates() {
					fmt.Fprintf(out, "candidate %-40s %d users\n", textsafe.Clean(v.GetValue()), v.GetUsers())
				}
				return nil
			case verb == "memberships":
				if len(args) != 0 {
					return errUsage
				}
				l, err := c.IdpGroups(ctx, "")
				if err != nil {
					return err
				}
				if len(l.GetMemberships()) == 0 {
					fmt.Fprintln(out, "No proposals.")
				}
				for _, m := range l.GetMemberships() {
					fmt.Fprintf(out, "%-10s %-20s %-20s since %s\n", m.GetState(), m.GetLogin(), m.GetGroup(),
						time.UnixMilli(m.GetSinceMs()).Local().Format(time.DateTime))
				}
				return nil
			}
			if len(args) != 2 {
				return errUsage
			}
			op, err := c.RuleMembershipOp(ctx, args[0], args[1], verb == "approve")
			if err != nil {
				return err
			}
			return appliedTo(out)(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// edgeAdmin is admin edge list|attach|detach (release 0.22, plan 32 §4.4).
func edgeAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var relay, spki *string
		if verb == "attach" {
			relay = fs.String("relay", "", "the relay `URL` https://<host>[:<port>] of the edge for the nodes (default: the host of the public URL)")
			spki = fs.String("spki", "", "a pin of the TLS key of the edge: the SHA-256 of its SPKI in `hex` (default: the web PKI)")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				l, err := c.Edges(ctx)
				if err != nil {
					return err
				}
				if len(l) == 0 {
					fmt.Fprintln(out, "No edge.")
				}
				for _, e := range l {
					line := e.GetPublicUrl()
					if e.GetRelayUrl() != "" {
						line += " (relay " + e.GetRelayUrl() + ")"
					}
					if len(e.GetSpki()) > 0 {
						line += " (pin " + hex.EncodeToString(e.GetSpki()) + ")"
					}
					fmt.Fprintln(out, line)
				}
				return nil
			case "detach":
				if len(args) != 1 {
					return errUsage
				}
				return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetEdgeAttachment{PublicUrl: args[0], Remove: true})))
			}
			if len(args) != 1 {
				return errUsage
			}
			op := &raftv1.SetEdgeAttachment{PublicUrl: args[0], RelayUrl: *relay}
			if *spki != "" {
				b, err := hex.DecodeString(strings.ReplaceAll(*spki, ":", ""))
				if err != nil || len(b) != 32 {
					return fmt.Errorf("-spki: 32 bytes in hex")
				}
				op.Spki = b
			}
			if err := appliedTo(out)(c.Submit(ctx, admin.Op(op))); err != nil {
				return err
			}
			fmt.Fprintln(out, "The credential nodes publish to the edge and poll it now; the edge needs the network in its "+
				"configuration (magrathea edge, networks).")
			return nil
		}
	}
}

// accessAdmin is admin access list|on|off|approve|deny (release 0.22, plan 32 §5.2).
func accessAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var user, newUser, display, roles, profile, mode *string
		if verb == "approve" {
			user = fs.String("user", "", "the device belongs to this existing user (`login`)")
			newUser = fs.String("new-user", "", "the device belongs to a new local user with this `login` (the user sets the credentials on the device)")
			display = fs.String("display-name", "", "the display name of the new user")
			roles = fs.String("roles", "", "the roles of the new user, separated by commas (critical)")
			profile = fs.String("profile", "", "the device belongs to this `profile`")
			mode = fs.String("mode", "auto", "approval mode: auto, auto-restricted, holding or approval")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				l, err := c.AccessRequests(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Access requests: %s\n", map[bool]string{true: "on", false: "off"}[l.GetRequestAccess()])
				for _, r := range l.GetRequests() {
					fmt.Fprintf(out, "%-8s %s %-20s code %s  claims %q <%s>  %s  until %s\n", r.GetState(), r.GetId(),
						r.GetName(), r.GetVerificationCode(), textsafe.Clean(r.GetClaimedName()),
						textsafe.Clean(r.GetClaimedEmail()), textsafe.Clean(r.GetPlatform()),
						time.UnixMilli(r.GetExpiresMs()).Local().Format(time.DateTime))
					for _, d := range r.GetAcceptedDocuments() { // release 0.40 (plan 47 §5.4)
						fmt.Fprintf(out, "         accepted: %s\n", textsafe.Clean(d))
					}
				}
				return nil
			case "on", "off":
				if len(args) != 0 {
					return errUsage
				}
				return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetRequestAccess{On: verb == "on"})))
			}
			if len(args) != 1 {
				return errUsage
			}
			var owner *admin.AccessOwner
			if verb == "approve" {
				n := 0
				for _, v := range []string{*user, *newUser, *profile} {
					if v != "" {
						n++
					}
				}
				if n != 1 {
					return fmt.Errorf("approve: give one of -user, -new-user or -profile")
				}
				owner = &admin.AccessOwner{User: *user, Profile: *profile, Mode: *mode}
				if *newUser != "" {
					owner.NewUser = &raftv1.CreateUser{Login: *newUser, DisplayName: *display, Roles: splitList(*roles)}
				}
			}
			op, err := c.AccessDecisionOp(ctx, args[0], owner)
			if err != nil {
				return err
			}
			if err := appliedTo(out)(c.Submit(ctx, admin.Op(op))); err != nil {
				return err
			}
			if verb == "approve" {
				fmt.Fprintln(out, "Compare the verification code with the code on the device. The device gets its certificates "+
					"at its next poll.")
			}
			return nil
		}
	}
}

// idpScimToken is admin idp scim-token [-remove] <idp> (release 0.23, plan 32 §13.1): a new random token, shown one
// time; the state gets only its hash.
func idpScimToken(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		remove := fs.Bool("remove", false, "remove the SCIM token of the IdP (SCIM stops)")
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			if fs.NArg() != 1 {
				return errUsage
			}
			i, err := c.Idp(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			if i == nil {
				return fmt.Errorf("no IdP %q", fs.Arg(0))
			}
			if *remove {
				return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetScimToken{IdpId: i.GetId(), Remove: true})))
			}
			token, err := admin.NewScimToken()
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte(token))
			if err := appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetScimToken{IdpId: i.GetId(), TokenHash: sum[:]}))); err != nil {
				return err
			}
			fmt.Fprintf(out, "The SCIM token of %s (shown only now; a new token replaces it):\n  %s\n", i.GetName(), token)
			edges, err := c.Edges(ctx)
			if err == nil && len(edges) > 0 {
				fmt.Fprintf(out, "The SCIM URL (the tenant URL of the IdP): %s/scim/v2\n", edges[0].GetPublicUrl())
			} else {
				fmt.Fprintln(out, "The network has no edge yet: SCIM needs one (magrathea admin edge attach).")
			}
			return nil
		}
	}
}

// idpScimHeld is admin idp scim-held <idp> and admin idp scim-hold approve|reject <idp> (release 0.23, plan 32
// §13.1): the SCIM state, and the decision about the deactivations that the mass brake holds.
func idpScimHeld(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			if fs.NArg() != 1 {
				return errUsage
			}
			st, err := c.ScimState(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			if verb == "scim-held" {
				if st.GetToken() {
					fmt.Fprintf(out, "SCIM token since %s; %d users, %d groups\n",
						time.UnixMilli(st.GetTokenCreatedMs()).Local().Format(time.DateTime), st.GetUsers(), st.GetGroups())
				} else {
					fmt.Fprintln(out, "No SCIM token.")
				}
				if len(st.GetHeld()) == 0 {
					fmt.Fprintln(out, "No held deactivations.")
				}
				for _, h := range st.GetHeld() {
					fmt.Fprintf(out, "held  %-20s since %s\n", h.GetLogin(), time.UnixMilli(h.GetHeldMs()).Local().Format(time.DateTime))
				}
				return nil
			}
			i, err := c.Idp(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.DecideScimHold{IdpId: i.GetId(), Approve: verb == "approve"})))
		}
	}
}

// idpLocalCredentials is admin idp local-credentials [refused|permitted] (release 0.36, plan 32 §2.11): without a
// mode, the setting and the number of the users of an IdP with local credentials.
func idpLocalCredentials(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			switch fs.NArg() {
			case 0:
				l, err := c.ListIdpsFull(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "oidc.local_credentials: %s\n", l.GetOidcLocalCredentials())
				fmt.Fprintf(out, "users of an IdP with a password or TOTP of Magrathea: %d\n",
					l.GetIdpUsersWithLocalCredentials())
				return nil
			case 1:
				return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetOidcLocalCredentials{Mode: fs.Arg(0)})))
			}
			return errUsage
		}
	}
}

// adminUserRemoveCredentials is admin user remove-credentials <login> (release 0.36, plan 32 §2.11): the password,
// the TOTP secret and the recovery codes of a user of an IdP go; the passkeys stay.
func adminUserRemoveCredentials(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			op, err := st.c.RemoveLocalCredentialsOp(st.ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// idpRoleDevice is admin idp role-device [mode] (S-16, release 0.24, ADR-0057): without a mode, the setting.
func idpRoleDevice(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			switch fs.NArg() {
			case 0:
				l, err := c.ListIdpsFull(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "oidc.role_device: %s\n", l.GetOidcRoleDevice())
				return nil
			case 1:
				return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.SetOidcRoleDevice{Mode: fs.Arg(0)})))
			}
			return errUsage
		}
	}
}

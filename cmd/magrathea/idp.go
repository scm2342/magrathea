package main

// magrathea admin idp … and admin user idp (release 0.21, plan 32 §11.1).

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/identity/rules"
)

// idpAdmin is admin idp list|show|put|remove.
func idpAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var spec admin.IdpSpec
		clients := map[string]*string{}
		secrets := map[string]*string{}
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

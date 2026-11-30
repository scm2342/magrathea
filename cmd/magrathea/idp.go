package main

// magrathea admin idp … and admin user idp (release 0.21, plan 32 §11.1).

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/scm2342/magrathea/internal/admin"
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

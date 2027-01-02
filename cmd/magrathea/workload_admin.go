//go:build !magrathea_agent

package main

// admin workload class and admin workload token (release 0.58, plan 73 §12): the workload classes of dark services.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// workloadClassAdmin is admin workload class list|show|put|remove|suspend|resume.
func workloadClassAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			name, profile, identity, strict, cluster, namespace, account, uid *string
			maxInstances                                                      *uint
			lifetime                                                          *time.Duration
			noK8s                                                             *bool
		)
		if verb == "put" {
			name = fs.String("name", "", "the name of the class: a DNS label, <class>.<zone> has all its instances (does not change)")
			profile = fs.String("profile", "", "the profile of the instances: strict outbound, no other devices, no join token (does not change)")
			maxInstances = fs.Uint("max-instances", 0, fmt.Sprintf("the maximum number of instances, 1 to 1000 (default %d)",
				admin.DefaultWorkloadInstances))
			lifetime = durationFlag(fs, "token-lifetime", 0, "the longest lifetime of a token of the class (default 24h, at most 30d)")
			identity = fs.String("identity", "", "on: the library gives the identity of the caller to the application; off (default)")
			strict = fs.String("identity-strict", "", "on: identity: strict, the identity of the caller only from the table of "+
				"the callers; the instances learn the logins, the devices and the keys of each source (needs -identity on); "+
				"off (default); not given: a change keeps it")
			cluster = fs.String("k8s-cluster", "", "the Kubernetes cluster of the ServiceAccount whose tokens enroll instances")
			namespace = fs.String("k8s-namespace", "", "the namespace of that ServiceAccount")
			account = fs.String("k8s-service-account", "", "the name of that ServiceAccount")
			uid = fs.String("k8s-service-account-uid", "", "the UID of that ServiceAccount (kubectl get sa <name> -o jsonpath='{.metadata.uid}')")
			noK8s = fs.Bool("no-k8s", false, "remove the binding to a ServiceAccount")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				l, err := c.WorkloadClasses(ctx)
				if err != nil {
					return err
				}
				if j := jsonResult(out); j != nil {
					j.set("classes", protoJSON(l.GetClasses()))
					return nil
				}
				if len(l.GetClasses()) == 0 {
					fmt.Fprintln(out, "No workload class (make one: magrathea admin workload class put -name <name> -profile <profile>).")
				}
				for _, w := range l.GetClasses() {
					fmt.Fprintf(out, "%-16s %s\n", textsafe.Clean(w.GetClass().GetName()), textsafe.Clean(admin.WorkloadClassText(w)))
				}
				return nil
			case "show", "remove", "suspend", "resume":
				if len(args) != 1 {
					return errUsage
				}
				switch verb {
				case "show":
					w, err := c.WorkloadClass(ctx, args[0])
					if err != nil {
						return err
					}
					if w == nil {
						return fmt.Errorf("no workload class %s", args[0])
					}
					if j := jsonResult(out); j != nil {
						j.set("class", protoJSON([]*apiv1.WorkloadClassInfo{w})[0])
						return nil
					}
					workloadClassText(out, w)
					return nil
				case "remove":
					op, err := c.WorkloadClassRemoveOp(ctx, args[0])
					if err != nil {
						return err
					}
					return appliedTo(out)(c.Submit(ctx, op))
				}
				state := map[string]string{"suspend": "suspended", "resume": "active"}[verb]
				op, err := c.WorkloadStateOp(ctx, args[0], state)
				if err != nil {
					return err
				}
				return appliedTo(out)(c.Submit(ctx, op))
			}
			if len(args) != 0 || *name == "" {
				return errUsage
			}
			spec := admin.WorkloadClassSpec{Name: *name, Profile: *profile, MaxInstances: uint32(*maxInstances),
				TokenLifetime: *lifetime, Identity: *identity, IdentityStrict: *strict, K8sCluster: *cluster, K8sNamespace: *namespace,
				K8sServiceAccount: *account, K8sServiceAccountUID: *uid, NoK8s: *noK8s}
			o, err := c.PutWorkloadClassOp(ctx, spec)
			if err != nil {
				return err
			}
			if err := appliedTo(out)(c.Submit(ctx, admin.Op(o))); err != nil {
				return err
			}
			fmt.Fprintf(out, "Make a token for the instances: magrathea admin workload token create %s\n", o.GetName())
			return nil
		}
	}
}

// workloadClassJoin is admin workload class join <name>: the join text of a class with a Kubernetes ServiceAccount
// (plan 73 §14). It has no token: the instances enroll with their ServiceAccount token.
func workloadClassJoin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		valid := durationFlag(fs, "valid", 365*24*time.Hour, "the validity of the join text (at most 3 years)")
		out := fs.String("out", "", "write the join text to this `file`")
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			text, err := st.c.WorkloadClassJoin(st.ctx, fs.Arg(0), *valid)
			if err != nil {
				return err
			}
			if *out != "" {
				if err := os.WriteFile(*out, []byte(text+"\n"), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(x.stdout, "The join text is %s (not a secret: the instances enroll with their ServiceAccount token).\n", *out)
				return nil
			}
			fmt.Fprintln(x.stdout, text)
			return nil
		}
	}
}

// workloadClassText writes the class with its open tokens.
func workloadClassText(out io.Writer, w *apiv1.WorkloadClassInfo) {
	c := w.GetClass()
	fmt.Fprintf(out, "Class:     %s (%s)\n", textsafe.Clean(c.GetName()), c.GetId())
	fmt.Fprintf(out, "Details:   %s\n", textsafe.Clean(admin.WorkloadClassText(w)))
	if len(w.GetTokens()) == 0 {
		fmt.Fprintln(out, "Tokens:    none open")
		return
	}
	fmt.Fprintln(out, "Tokens:")
	for _, t := range w.GetTokens() {
		inst := ""
		if t.GetInstance() != "" {
			inst = ", instance " + textsafe.Clean(t.GetInstance())
		}
		fmt.Fprintf(out, "  %s  %d of %d uses, until %s%s\n", t.GetId(), t.GetUses(), t.GetMaxUses(),
			time.UnixMilli(t.GetExpiresMs()).Local().Format(time.DateTime), inst)
	}
}

// workloadTokenAdmin is admin workload token create|revoke.
func workloadTokenAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			uses     *uint
			instance *string
			valid    *time.Duration
		)
		if verb == "create" {
			uses = fs.Uint("uses", 1, "the number of enrollments (1 to 1000); more uses make a long-lived secret")
			instance = fs.String("instance", "", "a fixed `name` of the instance (a slot: each enrollment with the "+
				"token gives this device new keys; the name of an instance that exists: review high)")
			valid = durationFlag(fs, "valid", 0, "the validity of the token (default: the token lifetime of the class)")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			if verb == "revoke" {
				if len(args) != 2 {
					return errUsage
				}
				op, err := c.WorkloadTokenRevokeOp(ctx, args[0], args[1])
				if err != nil {
					return err
				}
				return appliedTo(out)(c.Submit(ctx, op))
			}
			if len(args) != 1 {
				return errUsage
			}
			if *uses > 1000 {
				return fmt.Errorf("-uses %d: at most 1000", *uses)
			}
			t, _, err := c.NewWorkloadToken(ctx, args[0], *instance, uint32(*uses), *valid)
			if err != nil {
				return err
			}
			_, err = c.Submit(ctx, admin.Op(t))
			var pe *admin.ProposedError
			if errors.As(err, &pe) {
				if err := appliedTo(out)(0, err); err != nil {
					return err
				}
				fmt.Fprintf(out, "After the approval, on this device: magrathea admin token show %s\n", t.GetId())
				return nil
			}
			if err != nil {
				admin.ForgetTokens(err, admin.Op(t)) // S-642: the value of a token that is not submitted does not stay
				return err
			}
			text, err := c.JoinTextFor(ctx, t.GetId())
			if err != nil {
				return err
			}
			fmt.Fprintln(out, "Give this text to the application (magrathea_embed_config_set_join); it is a secret:")
			fmt.Fprintln(secretWriter(out), text)
			return nil
		}
	}
}

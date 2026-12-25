//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const configUsage = "usage: magrathea config export [-types <type,…>] [-out <file>] | plan [-detailed-exitcode] <file> |\n" +
	"  propose [-commit <ID>] [-replace] [-wait <duration>] [-approve] [-secret <ref>=<file>]… <file> | status |\n" +
	"  withdraw <change set> | manage [-only <proposer,…>] [-yes] <type,…> | unmanage [-yes] <type,…>\n" +
	"With MAGRATHEA_PROPOSER_TOKEN_FILE (or MAGRATHEA_PROPOSER_TOKEN), the command acts as the proposer of the token\n" +
	"(a CI job): export, plan, propose (without -approve and -secret) and withdraw, only of its object types.\n"

// configCommand is `magrathea config` (plan 43, ADR-0073): the network configuration as a document.
func configCommand() *command {
	st := &clientCtx{}
	fail := func(stderr io.Writer, err error) int {
		fmt.Fprintf(stderr, "magrathea config: %v\n", err)
		return exitCode(err)
	}
	return &command{name: "config", usage: configUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			dir := fs.String("dir", clientDefaultDir(), dirHelp)
			socket := fs.String("socket", "", socketHelpClient)
			yes := fs.Bool("yes", false, "manage, unmanage: apply the change set without a question (the review is still shown)")
			return func() int {
				st.yes = *yes // question 578: -yes also before the subcommand
				st.ctx, st.cancel = x.deadline(2 * time.Minute)
				// Plan 43 §6: a proposer token in the environment: the client of the proposer, no agent.
				if tok, ok, err := admin.ProposerTokenFromEnv(); ok {
					if err != nil {
						return fail(x.stderr, err)
					}
					c, err := admin.NewProposerClient(st.ctx, tok)
					if err != nil {
						return fail(x.stderr, err)
					}
					st.c = c
					return next
				}
				c, err := openClientIn(x.ctx, *dir, *socket)
				if err != nil {
					return fail(x.stderr, err)
				}
				c.Confirm = reviewer(x.stdout, x.stderr, true, false) // the review is shown before (-approve)
				c.ChangeStepUp = changeStepUp(x.stdout)
				st.c = c
				return next
			}
		},
		subs: []*command{
			withValues(map[string][]string{"types": netdoc.Types}, leaf("export", func(fs *flag.FlagSet, x cmdIO) func() int {
				types := fs.String("types", "", "the object `types`, separated by commas (default: all): "+
					strings.Join(netdoc.Types, ", "))
				out := fs.String("out", "", "write the document to this `file` (mode 0600; default: the standard output)")
				return func() int {
					if fs.NArg() != 0 {
						fmt.Fprint(x.stderr, configUsage)
						return 2
					}
					var list []string
					if *types != "" {
						for _, t := range strings.Split(*types, ",") {
							t = strings.TrimSpace(t)
							if !slices.Contains(netdoc.Types, t) {
								return fail(x.stderr, fmt.Errorf("unknown object type %q (the types: %s)", t,
									strings.Join(netdoc.Types, ", ")))
							}
							list = append(list, t)
						}
					}
					r, err := st.c.ExportDocument(st.ctx, list)
					if err != nil {
						return fail(x.stderr, err)
					}
					if *out == "" {
						_, err = x.stdout.Write(r.GetDocument())
					} else {
						err = writePrivate(*out, r.GetDocument())
					}
					if err != nil {
						return fail(x.stderr, err)
					}
					fmt.Fprintf(x.stderr, "revision %d, document hash %x\n", r.GetRevision(), r.GetDocumentHash())
					return 0
				}
			})),
			leaf("plan", func(fs *flag.FlagSet, x cmdIO) func() int {
				detailed := fs.Bool("detailed-exitcode", false, "the exit code 0 without a change, 2 with changes, 1 for an error")
				return func() int {
					if fs.NArg() != 1 {
						fmt.Fprint(x.stderr, configUsage)
						if *detailed { // S-213: 2 is "changes" with -detailed-exitcode
							return codeError
						}
						return codeUsage
					}
					doc, err := os.ReadFile(fs.Arg(0))
					if err != nil {
						return fail(x.stderr, err)
					}
					r, err := st.c.PlanDocument(st.ctx, doc)
					if err != nil {
						return fail(x.stderr, err)
					}
					writePlan(x.stdout, r)
					if *detailed && len(r.GetOperations()) > 0 {
						return planChanges // the exception of the table (doc/frontends.md)
					}
					return 0
				}
			}),
			leaf("propose", configPropose(st, fail)),
			leaf("status", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if fs.NArg() != 0 {
						fmt.Fprint(x.stderr, configUsage)
						return 2
					}
					r, err := st.c.ConfigStatus(st.ctx)
					if err != nil {
						return fail(x.stderr, err)
					}
					if len(r.GetTypes()) == 0 {
						fmt.Fprintln(x.stdout, "No object type has an applied document.")
					}
					writeDrift(x.stdout, r.GetTypes())
					for _, m := range r.GetManaged() { // plan 43 §7
						only := ""
						if len(m.GetProposerIds()) > 0 {
							only = " (only the documents of the proposers " + textsafe.Clean(strings.Join(m.GetProposerIds(), ", ")) + ")"
						}
						fmt.Fprintf(x.stdout, "%s: managed by a file%s\n", textsafe.Clean(m.GetType()), only)
					}
					writeScopeWarnings(st.ctx, st.c, x.stdout, r.GetManaged())
					return 0
				}
			}),
			{name: "manage", setup: configManage(st, fail, true), interspersed: true},
			{name: "unmanage", setup: configManage(st, fail, false), interspersed: true},
			leaf("withdraw", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if fs.NArg() != 1 {
						fmt.Fprint(x.stderr, configUsage)
						return 2
					}
					if st.c.Proposer() == "" {
						return fail(x.stderr, errors.New("a user withdraws a proposal with magrathea change reject"))
					}
					if err := st.c.WithdrawProposal(st.ctx, fs.Arg(0)); err != nil {
						return fail(x.stderr, err)
					}
					fmt.Fprintln(x.stdout, "Withdrawn.")
					return 0
				}
			}),
		}}
}

// writePlan writes the result of a plan: the base revision and the document hash, the changes, the review, the
// deletions and the warnings.
func writePlan(w io.Writer, r *apiv1.PlanResponse) {
	fmt.Fprintf(w, "Base revision %d, document hash %x (%s)\n", r.GetBaseRevision(), r.GetDocumentHash(),
		textsafe.Clean(strings.Join(r.GetTypes(), ", "))) // S-209: the types come from a node
	if len(r.GetOperations()) == 0 {
		fmt.Fprintln(w, "No change: the network is the document.")
	} else {
		fmt.Fprintf(w, "%d changes:\n", len(r.GetLines()))
		for _, l := range r.GetLines() {
			fmt.Fprintln(w, "  "+textsafe.Clean(l))
		}
		if r.GetEffects().GetRiskClass() != 0 {
			for _, l := range admin.ReviewLines(r.GetEffects()) {
				fmt.Fprintln(w, l)
			}
		}
		if n := r.GetDeletions(); n > 0 {
			fmt.Fprintf(w, "Deletions: %d\n", n)
		}
	}
	for _, warn := range r.GetWarnings() {
		fmt.Fprintln(w, "Warning: "+textsafe.Clean(warn))
	}
	writeDrift(w, r.GetDrift())
}

// writeDrift writes the last document of each type and the drift since it (plan 43 §5.2).
func writeDrift(w io.Writer, types []*apiv1.TypeStatus) {
	for _, t := range types {
		state := "no drift"
		if t.GetDrifted() {
			state = "drift"
		}
		fmt.Fprintf(w, "%s: the document of revision %d (%s, %x): %s\n", textsafe.Clean(t.GetType()), t.GetRevision(),
			textsafe.Clean(t.GetOrigin()), t.GetDocumentHash()[:min(8, len(t.GetDocumentHash()))], state)
		for _, l := range t.GetLines() {
			fmt.Fprintln(w, "    "+textsafe.Clean(l))
		}
		for _, r := range t.GetRevisions() {
			fmt.Fprintf(w, "  revision %d by %s at %s %s\n", r.GetNumber(), textsafe.Clean(r.GetAuthor()),
				localTime(time.UnixMilli(r.GetTimeMs())), textsafe.Clean(r.GetOrigin()))
		}
	}
}

// secretFlags is the repeated flag -secret <reference>=<file>.
type secretFlags map[string]string

func (s secretFlags) String() string { return "" }

func (s secretFlags) Set(v string) error {
	ref, file, ok := strings.Cut(v, "=")
	if !ok || ref == "" || file == "" {
		return fmt.Errorf("-secret %q: <reference>=<file>, for example idp/corp/web=web.secret", v)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	s[ref] = strings.TrimRight(string(b), "\r\n")
	return nil
}

// configPropose is `magrathea config propose` (plan 43 §4.1): the plan, then a signed change set of the document. The
// exit codes of -wait: 0 applied, 3 rejected or expired, 4 conflict (propose again), 5 the time ended.
func configPropose(st *clientCtx, fail func(io.Writer, error) int) func(*flag.FlagSet, cmdIO) func() int {
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		commit := fs.String("commit", "", "the git commit for the origin (default: git rev-parse HEAD in the folder of the file)")
		replace := fs.Bool("replace", false, "withdraw the older open document proposals of the author first")
		wait := durationFlag(fs, "wait", 0, "wait until the change set is applied, rejected, expired or in conflict (at most this long)")
		approve := fs.Bool("approve", false, "approve it as its author, with the step-up for this change set")
		secrets := secretFlags{}
		fs.Var(secrets, "secret", "a new client secret: `<reference>=<file>` (for example idp/corp/web=web.secret); repeatable")
		return func() int {
			if fs.NArg() != 1 {
				fmt.Fprint(x.stderr, configUsage)
				return 2
			}
			ctx, c := st.ctx, st.c
			if c.Proposer() != "" && (*approve || len(secrets) > 0) {
				return fail(x.stderr, errors.New("a proposer does not approve and does not set a secret"))
			}
			if *wait > 0 {
				var cancel context.CancelFunc
				ctx, cancel = deadline(*wait + 2*time.Minute)
				defer cancel()
			}
			doc, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return fail(x.stderr, err)
			}
			refs := make([]string, 0, len(secrets))
			for r := range secrets {
				refs = append(refs, r)
			}
			slices.Sort(refs)
			plan, err := c.PlanDocument(ctx, doc, refs...)
			if err != nil {
				return fail(x.stderr, err)
			}
			writePlan(x.stdout, plan)
			if len(plan.GetOperations()) == 0 {
				return 0
			}
			if err := c.SealIdpSecrets(ctx, plan, secrets); err != nil {
				return fail(x.stderr, err)
			}
			if *commit == "" {
				*commit = gitCommit(fs.Arg(0))
			}
			origin := "config: " + *commit
			if len(origin) > 120 {
				origin = origin[:120]
			}
			r, err := c.ProposeDocument(ctx, plan, origin, *replace)
			if err != nil {
				return fail(x.stderr, err)
			}
			id := r.GetChangeSetId()
			if r.GetExisting() {
				fmt.Fprintf(x.stdout, "The same document on the same revision is proposed already: %s\n", id)
			} else {
				fmt.Fprintf(x.stdout, "Proposed: %s (origin %q)\n", id, origin)
			}
			state := r.GetState()
			if *approve && state == apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
				if err := passkeyHint(ctx, c, id); err != nil {
					return fail(x.stderr, err)
				}
				if err := humanStepUp(ctx, c, id, "", x.stdout); err != nil {
					return fail(x.stderr, err)
				}
				d, err := c.Decide(ctx, id, true)
				if err != nil {
					return fail(x.stderr, err)
				}
				state = d.GetState()
			}
			switch state {
			case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
				fmt.Fprintln(x.stdout, "Applied.")
			case apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED:
				fmt.Fprintf(x.stdout, "It waits for the approval of an owner or admin: magrathea change approve %s\n", id)
			}
			if *wait <= 0 {
				if state == apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
					return codeWaits // plan 67 B24 (question 577): the proposal waits
				}
				return codeOK
			}
			return waitChangeSet(ctx, c, id, *wait, x.stdout)
		}
	}
}

// writeScopeWarnings warns about a proposer of -only that is revoked or expired (S-235, SR-2026-12-09b): then only
// break-glass changes the type. Without the role to list the proposers, it says nothing.
func writeScopeWarnings(ctx context.Context, c *admin.Client, w io.Writer, scopes []*raftv1.ManagedScope) {
	var ps []*apiv1.Proposer
	loaded := false
	now := time.Now().UnixMilli()
	for _, m := range scopes {
		for _, id := range m.GetProposerIds() {
			if !loaded {
				var err error
				if ps, err = c.Proposers(ctx); err != nil {
					return
				}
				loaded = true
			}
			i := slices.IndexFunc(ps, func(p *apiv1.Proposer) bool { return p.GetId() == id })
			if i >= 0 && ps[i].GetRevokedMs() == 0 && ps[i].GetExpiresMs() > now {
				continue
			}
			fmt.Fprintf(w, "Warning: the proposer %s of %s is revoked or expired: only break-glass changes the type. "+
				"Replace it: magrathea config manage -only <new proposer> %s\n", textsafe.Clean(id),
				textsafe.Clean(m.GetType()), textsafe.Clean(m.GetType()))
		}
	}
}

// planChanges is the exit code of config plan -detailed-exitcode when the plan has changes: the convention of
// Terraform, the only exception of the table of exit codes (a usage error of the command gives 1 with this flag).
const planChanges = 2

// waitChangeSet waits until the change set is applied (codeOK), rejected (codeRefused), expired or in conflict
// (codeError), or the time ends while it waits (codeWaits). Plan 67 B24 (question 577): the codes of the table.
func waitChangeSet(ctx context.Context, c *admin.Client, id string, d time.Duration, stdout io.Writer) int {
	end := time.Now().Add(d)
	every := 5 * time.Second
	if c.Proposer() != "" {
		every = time.Minute // S-234: a proposer has a limit of its polls on each node
	}
	for {
		g, err := c.ProposalState(ctx, id) // ConfigService: also for a proposer
		if err == nil {
			jsonChange(stdout, map[string]any{"state": changeStateName(g.GetState()), "change_set": id,
				"revision": g.GetRevision()})
			switch g.GetState() {
			case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
				fmt.Fprintf(stdout, "Applied: revision %d\n", g.GetRevision())
				return codeOK
			case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
				fmt.Fprintln(stdout, "Rejected.")
				return codeRefused
			case apiv1.ChangeSetState_CHANGE_SET_STATE_EXPIRED:
				fmt.Fprintln(stdout, "Expired: nobody approved it in time; propose it again.")
				return codeError
			case apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT:
				fmt.Fprintln(stdout, "In conflict: another change came first; plan and propose again.")
				return codeError
			}
		}
		if time.Now().After(end) {
			fmt.Fprintln(stdout, "The time ended; the change set still waits.")
			return codeWaits
		}
		select {
		case <-ctx.Done():
			return codeWaits
		case <-time.After(min(every, time.Until(end)+time.Second)):
		}
	}
}

// gitCommit is the commit of the folder of the file for the origin, with "+dirty" when the file has changes that are
// not committed; "unknown" without git.
func gitCommit(file string) string {
	dir := filepath.Dir(file)
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	commit := strings.TrimSpace(string(out))
	if st, err := exec.Command("git", "-C", dir, "status", "--porcelain", "--", filepath.Base(file)).Output(); err == nil &&
		len(strings.TrimSpace(string(st))) > 0 {
		commit += "+dirty"
	}
	return commit
}

// writePrivate writes data to the file with the mode 0600, also when the file exists with another mode (S-203): the
// mode changes before the data comes.
func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// configManage is config manage [-only <proposer,…>] <type,…> and config unmanage <type,…> (plan 43 §7, critical):
// the managed scopes of the network, with a change set of the whole list.
func configManage(st *clientCtx, fail func(io.Writer, error) int, manage bool) func(*flag.FlagSet, cmdIO) func() int {
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		var only *string
		if manage {
			only = fs.String("only", "", "only the documents of these proposers (names), separated by commas")
		}
		yes := fs.Bool("yes", false, "apply the change set without a question (the review is still shown)")
		return func() int {
			if fs.NArg() != 1 {
				fmt.Fprint(x.stderr, configUsage)
				return 2
			}
			ctx, c := st.ctx, st.c
			r, err := c.ConfigStatus(ctx)
			if err != nil {
				return fail(x.stderr, err)
			}
			scopes := map[string][]string{}
			for _, m := range r.GetManaged() {
				scopes[m.GetType()] = m.GetProposerIds()
			}
			var ids []string
			if manage && *only != "" {
				ps, err := c.Proposers(ctx)
				if err != nil {
					return fail(x.stderr, err)
				}
				for _, name := range splitList(*only) {
					i := slices.IndexFunc(ps, func(p *apiv1.Proposer) bool { return p.GetName() == name && p.GetRevokedMs() == 0 })
					if i < 0 {
						return fail(x.stderr, fmt.Errorf("no active proposer %q", name))
					}
					ids = append(ids, ps[i].GetId())
				}
			}
			for _, t := range splitList(fs.Arg(0)) {
				if !slices.Contains(netdoc.Types, t) {
					return fail(x.stderr, fmt.Errorf("object type %q (%s)", t, strings.Join(netdoc.Types, ", ")))
				}
				if manage {
					scopes[t] = ids
				} else {
					delete(scopes, t)
				}
			}
			op := &raftv1.SetManagedScopes{}
			for _, t := range slices.Sorted(maps.Keys(scopes)) {
				op.Scopes = append(op.Scopes, &raftv1.ManagedScope{Type: t, ProposerIds: scopes[t]})
			}
			c.Confirm = reviewerOf(x.stdout, x.stderr, *yes || st.yes, true, func() string { return fs.Arg(0) })
			if err := appliedTo(x.stdout)(c.Submit(ctx, admin.Op(op))); err != nil {
				return fail(x.stderr, err)
			}
			return takeResult(x.stdout)
		}
	}
}

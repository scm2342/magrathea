//go:build !magrathea_agent

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/rootkey"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/term"
	"google.golang.org/protobuf/proto"
)

const changeUsage = `usage: magrathea change <command>
  list [-n 20]          the newest revisions (hash chain checked)
  list -proposed        the change sets that wait for an approval
  show <revision>       the operations of a revision and its undo operations
  show <change set ID>  a proposed change set: operations, review, approvals
  approve|reject <ID>   approve (review, step-up) or reject a proposed change set
  approve -root-key <file> [-reason <text>] <ID>
                        break-glass: approve with the offline root key (the network can require the reason)
  rebase <ID>           propose a change set in conflict again, at the current revision (then approve it)
  rollback <revision>   revert a revision with a new change set
`

// changeCommand is `magrathea change` and its commands.
func changeCommand() *command {
	st := &clientCtx{}
	leafYes := new(bool)  // -yes after the subcommand (question 578)
	object := new(string) // the object of an own change set for the typed name (changeLeafObject, S-538)
	fail := func(stderr io.Writer, err error) int {
		fmt.Fprintf(stderr, "magrathea change: %v\n", err)
		return exitCode(err)
	}
	usage := func(stderr io.Writer) int { fmt.Fprint(stderr, changeUsage); return 2 }
	cmd := &command{name: "change", usage: changeUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			dir := fs.String("dir", clientDefaultDir(), dirHelp)
			socket := fs.String("socket", "", socketHelpClient)
			yes := fs.Bool("yes", false, "approve or roll back without a question (the review is still shown)")
			return func() int {
				c, err := openClientIn(x.ctx, *dir, *socket)
				if err != nil {
					return fail(x.stderr, err)
				}
				c.Confirm = reviewerOf(x.stdout, x.stderr, *yes || *leafYes, true, func() string { return *object })
				c.ChangeStepUp = changeStepUp(x.stdout)
				st.c = c
				st.ctx, st.cancel = x.deadline(2 * time.Minute)
				return next
			}
		},
		subs: []*command{
			leaf("list", func(fs *flag.FlagSet, x cmdIO) func() int {
				limit := fs.Uint("n", 20, "number of revisions")
				proposed := fs.Bool("proposed", false, "the change sets that wait for an approval")
				return func() int {
					ctx, c, stdout := st.ctx, st.c, x.stdout
					fail := func(err error) int { return fail(x.stderr, err) }
					if fs.NArg() != 0 {
						return usage(x.stderr)
					}
					if *proposed {
						list, err := c.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
						if err != nil {
							return fail(err)
						}
						if j := jsonResult(stdout); j != nil {
							var sets []map[string]any
							for _, g := range list {
								d := admin.Decode(g)
								sets = append(sets, map[string]any{"id": d.CS.GetId(), "created_ms": d.CS.GetCreatedMs(),
									"risk": admin.RiskName(g.GetEffects()), "operations": len(d.CS.GetOperations()),
									"approvals": len(g.GetApprovals()), "proposer_id": d.CS.GetProposerId(),
									"author_user_id": d.CS.GetAuthorUserId()})
							}
							j.set("change_sets", append([]map[string]any{}, sets...))
							return 0
						}
						for _, g := range list {
							cs := &raftv1.ChangeSet{}
							_ = proto.Unmarshal(g.GetChangeSet().GetBody(), cs)
							line := fmt.Sprintf("%s  %s  risk %-8s %d operations, %d approvals", cs.GetId(),
								localTime(time.UnixMilli(cs.GetCreatedMs())), admin.RiskName(g.GetEffects()),
								len(cs.GetOperations()), len(g.GetApprovals()))
							if p := cs.GetProposerId(); p != "" {
								line += "  by the proposer " + p
							}
							if o := cs.GetOrigin(); o != "" {
								line += fmt.Sprintf("  from %q (not verified)", o)
							}
							fmt.Fprintln(stdout, line)
						}
						// The own change sets in conflict: an older base revision (plans/22: rebase them).
						if conflicts, err := c.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT); err == nil {
							user, _ := c.User(ctx)
							for _, g := range conflicts {
								if d := admin.Decode(g); d.CS.GetAuthorUserId() == user {
									fmt.Fprintf(stdout, "%s  conflict (the base revision is old): magrathea change rebase %s\n", d.CS.GetId(), d.CS.GetId())
								}
							}
						}
						return 0
					}
					revs, err := c.Revisions(ctx, uint32(*limit))
					if err != nil {
						return fail(err)
					}
					if !admin.ChainOK(revs) {
						return fail(fmt.Errorf("the hash chain of the revisions is broken"))
					}
					if j := jsonResult(stdout); j != nil {
						j.set("revisions", protoJSON(revs))
						return 0
					}
					t := newTable(stdout, "REVISION", "APPLIED", "AUTHOR", "UNDO", "HASH")
					for _, r := range revs {
						rev := "irreversible"
						if r.GetReversible() {
							rev = "reversible"
						}
						author := r.GetAuthorLogin()
						if r.GetNumber() == 0 {
							author, rev = "(init)", "-"
						}
						t.row(fmt.Sprint(r.GetNumber()), localTime(time.UnixMilli(r.GetAppliedMs())), author, rev,
							hex.EncodeToString(r.GetHash())[:16])
					}
					t.flush()
					if !admin.ChainOK(revs) {
						return fail(fmt.Errorf("the hash chain of the revisions is broken"))
					}
					return 0
				}
			}),
			leaf("approve", changeDecide(st, "approve", fail, usage)),
			leaf("reject", changeDecide(st, "reject", fail, usage)),
			leaf("rebase", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					ctx, c, stdout := st.ctx, st.c, x.stdout
					fail := func(err error) int { return fail(x.stderr, err) }
					if fs.NArg() != 1 {
						return usage(x.stderr)
					}
					newID, e, err := c.Rebase(ctx, fs.Arg(0))
					if err != nil {
						return fail(err)
					}
					for _, l := range admin.ReviewLines(e) {
						fmt.Fprintln(stdout, l)
					}
					fmt.Fprintf(stdout, "Proposed again as %s. Approve it with: magrathea change approve %s\n", newID, newID)
					return 0
				}
			}),
			leaf("show", changeShow(st, "show", nil, fail, usage)),
			leaf("rollback", changeShow(st, "rollback", object, fail, usage)),
		}}
	yesBelow(cmd, leafYes, "approve or roll back without a question (the review is still shown)")
	return cmd
}

// changeDecide is change approve or change reject.
func changeDecide(st *clientCtx, verb string, failTo func(io.Writer, error) int, usage func(io.Writer) int) func(*flag.FlagSet, cmdIO) func() int {
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		rf := addRootFlags(fs) // break-glass (ADR-0035): approve as an owner with the offline root
		pwFile := fs.String("password-file", "", "an MCP proposal: read the password of the step-up from this `file` (automation)")
		reason := fs.String("reason", "", "break-glass: the reason (one line, at most 500 characters); the network can require it")
		return func() int {
			ctx, c, stdout, stderr := st.ctx, st.c, x.stdout, x.stderr
			fail := func(err error) int { return failTo(stderr, err) }
			breakGlass := *rf.file != "" || *rf.detached
			if fs.NArg() != 1 || (breakGlass && verb != "approve") {
				return usage(stderr)
			}
			var err error
			id := fs.Arg(0)
			var r *apiv1.ApproveChangeSetResponse
			if breakGlass {
				root, rerr := rf.signer(ctx, c, x)
				if rerr != nil {
					return fail(rerr)
				}
				fmt.Fprintln(stdout, "Break-glass: the approval with the offline root replaces a second owner or admin. All admins see an alert.")
				// Plan 47 §7.3: the attestation break-glass of the network (its text, and its hash in the root approval).
				var hash []byte
				if ds, derr := c.Documents(ctx, false); derr == nil {
					for _, s := range ds {
						if d := s.GetDocument(); d.GetType() == consent.TypeBreakGlass {
							full, ferr := c.Document(ctx, d.GetId(), nil)
							if ferr != nil {
								return fail(ferr)
							}
							fmt.Fprintf(stdout, "%s\n%s\n", cleanLines(full.GetTitle()), cleanLines(full.GetText()))
							hash = full.GetHash()
							if d.GetRequired() && *reason == "" {
								return fail(errors.New("the network requires the reason of a break-glass approval: -reason <text>"))
							}
						}
					}
				}
				r, err = c.BreakGlassReason(ctx, id, root, hash, *reason)
			} else {
				if verb == "approve" {
					if err := passkeyHint(ctx, c, id); err != nil {
						return fail(err)
					}
					if err := humanStepUp(ctx, c, id, *pwFile, stdout); err != nil {
						return fail(err)
					}
				}
				r, err = c.Decide(ctx, id, verb == "approve")
			}
			if err != nil && strings.Contains(err.Error(), "is conflict") {
				fmt.Fprintf(stderr, "The base revision of %s is old (another change came first). Make a new proposal with the same"+
					" operations, review it and approve it: magrathea change rebase %s\n", id, id)
			}
			if err != nil {
				return fail(err)
			}
			jsonChange(stdout, map[string]any{"state": changeStateName(r.GetState()), "change_set": id,
				"revision": r.GetRevision()})
			switch r.GetState() {
			case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
				fmt.Fprintf(stdout, "Applied: revision %d\n", r.GetRevision())
				loweringNote(ctx, c, id, stdout) // S-170: a weaker table waits
				// The join text of a token that an MCP session of this user proposed (plans/22).
				if g, err := c.ChangeSet(ctx, id); err == nil {
					for tok, text := range c.JoinTexts(ctx, admin.Decode(g)) {
						fmt.Fprintf(stdout, "Join text of token %s (give it only to the new device):\n", tok)
						fmt.Fprintln(secretWriter(stdout), text)
					}
				}
			case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
				fmt.Fprintln(stdout, "Rejected.")
			case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
				fmt.Fprintln(stdout, "Approved. The cluster manifest of the change set waits for the signatures of the voter nodes.")
			default:
				// A guard (a managed scope, plan 43 §7; plan 50 §5): more approvals do not apply it.
				if g, err := c.ChangeSet(ctx, id); err == nil && admin.GuardOf(g.GetEffects()) != "" {
					fmt.Fprintf(stdout, "Approved, but it does not apply: %s. Only break-glass applies it: magrathea change "+
						"approve -root-key <file> %s\n", textsafe.Clean(admin.GuardOf(g.GetEffects())), id)
					return codeRefused // plan 67 B24: the guard refuses it
				}
				fmt.Fprintln(stdout, "Approved. The change set still waits for the approval of a second owner or admin.")
			}
			return 0
		}
	}
}

// changeStateName is the state of a change set in lower case (applied, proposed, rejected, …).
func changeStateName(s apiv1.ChangeSetState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "CHANGE_SET_STATE_"))
}

// changeLeafObject is the object of a command of magrathea change for the typed name of a critical change
// (confirmChange): rollback makes an own change set, and its object is the revision number; the other commands
// (approve, reject) decide on the change set of another person and ask only y (S-538).
func changeLeafObject(verb string, args []string) string {
	if verb != "rollback" {
		return ""
	}
	return changeObject(args, nil)
}

// changeShow is change show or change rollback; object gets the object of a rollback (changeLeafObject).
func changeShow(st *clientCtx, verb string, object *string, failTo func(io.Writer, error) int, usage func(io.Writer) int) func(*flag.FlagSet, cmdIO) func() int {
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		return func() int {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			fail := func(err error) int { return failTo(x.stderr, err) }
			if fs.NArg() != 1 {
				return usage(x.stderr)
			}
			if verb == "show" && strings.HasPrefix(fs.Arg(0), "chg_") {
				return showChangeSet(ctx, c, fs.Arg(0), stdout, fail)
			}
			n, err := strconv.ParseUint(fs.Arg(0), 10, 64)
			if err != nil {
				return usage(x.stderr)
			}
			if verb == "rollback" {
				*object = changeLeafObject(verb, fs.Args())
				rev, err := c.Rollback(ctx, n)
				var pe *admin.ProposedError
				if errors.As(err, &pe) {
					fmt.Fprintf(stdout, "Proposed: change set %s (it needs the approval of %s)\n", pe.ID, pe.Needs())
					return codeWaits
				}
				if err != nil {
					return fail(err)
				}
				fmt.Fprintf(stdout, "Revision %d reverted: revision %d\n", n, rev)
				return 0
			}
			r, err := c.Revision(ctx, n)
			if err != nil {
				return fail(err)
			}
			names := c.Names(ctx) // release 0.28: "name (ID)" in the operations
			fmt.Fprintf(stdout, "Revision %d by %s at %s, change set %s\nhash %x\nprev %x\nOperations:\n", r.GetNumber(),
				r.GetAuthorLogin(), localTime(time.UnixMilli(r.GetAppliedMs())), r.GetChangeSetId(), r.GetHash(), r.GetPrevHash())
			for _, op := range r.GetOperations() {
				fmt.Fprintf(stdout, "  %s\n", admin.OpTextIndent(op, names))
			}
			if r.GetReversible() {
				fmt.Fprintln(stdout, "Undo (magrathea change rollback):")
				for _, op := range r.GetUndo() {
					fmt.Fprintf(stdout, "  %s\n", admin.OpTextIndent(op, names))
				}
			} else {
				fmt.Fprintln(stdout, "Not reversible.")
			}
			return 0
		}
	}
}

// showChangeSet shows a change set with its state, operations, review and approvals (plans/19).
func showChangeSet(ctx context.Context, c *admin.Client, id string, stdout io.Writer, fail func(error) int) int {
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return fail(err)
	}
	d := admin.Decode(g)
	cs := d.CS
	var proposers []*apiv1.Proposer
	if cs.GetProposerId() != "" {
		proposers, _ = c.Proposers(ctx) // the name of the proposer and its maker; else the ID
	}
	author := textsafe.Clean(admin.AuthorText(cs, func(id string) string { return id }, proposers))
	fmt.Fprintf(stdout, "Change set %s, %s, by %s, base revision %d, expires %s\n", cs.GetId(),
		strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")), author,
		cs.GetBaseRevision(), localTime(time.UnixMilli(cs.GetExpiresMs())))
	// The hash that an approval signs (also a break-glass approval of the offline root, ADR-0044).
	h := sha256.Sum256(g.GetChangeSet().GetBody())
	fmt.Fprintf(stdout, "Hash: %x\n", h)
	if o := cs.GetOrigin(); o != "" {
		fmt.Fprintf(stdout, "Origin: %q (set by the client, not verified)\n", o)
	}
	if t := admin.DocumentText(cs); t != "" {
		fmt.Fprintf(stdout, "Document: %s\n", t)
	}
	fmt.Fprintln(stdout, "Operations:")
	names := c.Names(ctx) // release 0.28: "name (ID)" in the operations
	for _, op := range cs.GetOperations() {
		fmt.Fprintf(stdout, "  %s\n", admin.OpTextIndent(op, names))
	}
	if g.GetEffects().GetRiskClass() != apiv1.RiskClass_RISK_CLASS_UNSPECIFIED {
		for _, l := range admin.ReviewLines(g.GetEffects()) {
			fmt.Fprintln(stdout, l)
		}
	}
	fmt.Fprintln(stdout, "Approvals:")
	for _, ap := range d.Approvals {
		fmt.Fprintf(stdout, "  %s %s at %s\n", textsafe.Clean(admin.ApproverText(ap, func(id string) string { return id },
			proposers)),
			strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_")),
			localTime(time.UnixMilli(ap.GetTimeMs())))
	}
	return 0
}

// loadRootKey decrypts the offline root key (internal/rootkey) with the passphrase from a file or from the terminal.
func loadRootKey(file, passFile string, stderr io.Writer) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var pass string
	if passFile != "" {
		b, err := os.ReadFile(passFile)
		if err != nil {
			return nil, err
		}
		pass = strings.TrimRight(string(b), "\r\n")
	} else {
		fmt.Fprint(stderr, "Passphrase of the offline root key: ")
		f, ok := stdin.(*os.File)
		if ok && term.IsTerminal(int(f.Fd())) {
			b, err := askPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return nil, err
			}
			pass = string(b)
		} else {
			line, _ := askLine(stdin)
			pass = strings.TrimRight(line, "\r\n")
		}
	}
	return rootkey.Decrypt(data, pass)
}

// humanStepUp is the step-up for the approval of a proposal with an origin (an MCP proposal; F31 of the security
// review): the password and the TOTP code of a human, for this change set. A process of the user (an AI agent with
// a shell) has the session file, but not these factors.
func humanStepUp(ctx context.Context, c *admin.Client, id, pwFile string, stdout io.Writer) error {
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return err
	}
	d := admin.Decode(g)
	if d.CS.GetOrigin() == "" {
		return nil // auth.step_up.each_change (question 141): the client library asks (ChangeStepUp)
	}
	fmt.Fprintf(stdout, "This change set is from %q (not verified): its approval needs your password and TOTP code.\n",
		d.CS.GetOrigin())
	p := newPrompter(stdin, stdout)
	password, err := fromFileOr(p, pwFile, "Password")
	if err != nil {
		return err
	}
	code, err := p.code("TOTP code")
	if err != nil {
		return err
	}
	h := sha256.Sum256(g.GetChangeSet().GetBody())
	if err := c.StepUpFor(ctx, h[:], password, code); err != nil {
		return err
	}
	return saveSession(c)
}

// passkeyHint refuses an approval that needs a passkey in it (the policy of the network, F21 and question 150): the
// CLI has no passkeys (no cgo); the web GUI makes the assertion.
func passkeyHint(ctx context.Context, c *admin.Client, id string) error {
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return err
	}
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return err
	}
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(g.GetChangeSet().GetBody(), cs); err != nil {
		return err
	}
	// S-171: the requirement of the node for the author or for an approver (an older node: the policy).
	if admin.NeedsPasskey(g.GetEffects(), cs.GetAuthorUserId() == who.GetUserId(), who.GetStepUpCritical()) {
		return errors.New("this approval needs a passkey in it (the approval requirements of the network): approve " +
			"it in magrathea gui (page Changes)")
	}
	return nil
}

// changeStepUp asks for the password and the TOTP code of the step-up of one change set (auth.step_up.each_change,
// question 141): in a terminal, or the password from MAGRATHEA_PASSWORD_FILE and the code on stdin (automation).
func changeStepUp(stdout io.Writer) func(context.Context) (string, string, error) {
	return func(context.Context) (string, string, error) {
		fmt.Fprintln(stdout, "This change set needs a step-up for it (the approval requirements: magrathea admin approval show).")
		p := newPrompter(stdin, stdout)
		password, err := fromFileOr(p, os.Getenv("MAGRATHEA_PASSWORD_FILE"), "Password")
		if err != nil {
			return "", "", err
		}
		code, err := p.code("TOTP code")
		return password, code, err
	}
}

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// changeMain runs magrathea change list|show|rollback.
func changeMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea change", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+")")
	limit := fs.Uint("n", 20, "number of revisions")
	yes := fs.Bool("yes", false, "roll back without a question (the review is still shown)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func() int {
		fmt.Fprintln(stderr, "usage: magrathea change list [-n N] | list -proposed | show <revision | change set ID> | approve|reject <change set ID> | rollback <revision>")
		return 2
	}
	if fs.NArg() < 1 {
		return usage()
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "magrathea change: %v\n", err)
		return 1
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		return fail(err)
	}
	c.Confirm = reviewer(stdout, *yes)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch fs.Arg(0) {
	case "list":
		if fs.Arg(1) == "-proposed" {
			list, err := c.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
			if err != nil {
				return fail(err)
			}
			for _, g := range list {
				cs := &raftv1.ChangeSet{}
				_ = proto.Unmarshal(g.GetChangeSet().GetBody(), cs)
				fmt.Fprintf(stdout, "%s  %s  risk %-8s %d operations, %d approvals\n", cs.GetId(),
					time.UnixMilli(cs.GetCreatedMs()).UTC().Format(time.RFC3339), riskName(g.GetEffects()),
					len(cs.GetOperations()), len(g.GetApprovals()))
			}
			return 0
		}
		revs, err := c.Revisions(ctx, uint32(*limit))
		if err != nil {
			return fail(err)
		}
		for _, r := range revs {
			rev := "irreversible"
			if r.GetReversible() {
				rev = "reversible"
			}
			author := r.GetAuthorLogin()
			if r.GetNumber() == 0 {
				author, rev = "(init)", "-"
			}
			fmt.Fprintf(stdout, "%5d  %s  %-12s %-12s %s\n", r.GetNumber(),
				time.UnixMilli(r.GetAppliedMs()).UTC().Format(time.RFC3339), author, rev, hex.EncodeToString(r.GetHash())[:16])
		}
		if !admin.ChainOK(revs) {
			return fail(fmt.Errorf("the hash chain of the revisions is broken"))
		}
		return 0
	case "approve", "reject":
		if fs.NArg() != 2 {
			return usage()
		}
		r, err := c.Decide(ctx, fs.Arg(1), fs.Arg(0) == "approve")
		if err != nil {
			return fail(err)
		}
		switch r.GetState() {
		case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
			fmt.Fprintf(stdout, "Applied: revision %d\n", r.GetRevision())
		case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
			fmt.Fprintln(stdout, "Rejected.")
		default:
			fmt.Fprintln(stdout, "Approved. The change set still waits for the approval of a second owner or admin.")
		}
		return 0
	case "show", "rollback":
		if fs.NArg() != 2 {
			return usage()
		}
		if fs.Arg(0) == "show" && strings.HasPrefix(fs.Arg(1), "chg_") {
			return showChangeSet(ctx, c, fs.Arg(1), stdout, fail)
		}
		n, err := strconv.ParseUint(fs.Arg(1), 10, 64)
		if err != nil {
			return usage()
		}
		if fs.Arg(0) == "rollback" {
			rev, err := c.Rollback(ctx, n)
			var pe *admin.ProposedError
			if errors.As(err, &pe) {
				fmt.Fprintf(stdout, "Proposed: change set %s (it needs the approval of a second owner or admin)\n", pe.ID)
				return 0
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
		fmt.Fprintf(stdout, "Revision %d by %s at %s, change set %s\nhash %x\nprev %x\nOperations:\n", r.GetNumber(),
			r.GetAuthorLogin(), time.UnixMilli(r.GetAppliedMs()).UTC().Format(time.RFC3339), r.GetChangeSetId(), r.GetHash(), r.GetPrevHash())
		for _, op := range r.GetOperations() {
			fmt.Fprintf(stdout, "  %s\n", protojson.Format(op))
		}
		if r.GetReversible() {
			fmt.Fprintln(stdout, "Undo (magrathea change rollback):")
			for _, op := range r.GetUndo() {
				fmt.Fprintf(stdout, "  %s\n", protojson.Format(op))
			}
		} else {
			fmt.Fprintln(stdout, "Not reversible.")
		}
		return 0
	}
	return usage()
}

func riskName(e *apiv1.Effects) string {
	return strings.ToLower(strings.TrimPrefix(e.GetRiskClass().String(), "RISK_CLASS_"))
}

// showChangeSet shows a change set with its state, operations, review and approvals (plans/19).
func showChangeSet(ctx context.Context, c *admin.Client, id string, stdout io.Writer, fail func(error) int) int {
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return fail(err)
	}
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(g.GetChangeSet().GetBody(), cs); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Change set %s, %s, by %s, base revision %d, expires %s\nOperations:\n", cs.GetId(),
		strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")), cs.GetAuthorUserId(),
		cs.GetBaseRevision(), time.UnixMilli(cs.GetExpiresMs()).UTC().Format(time.RFC3339))
	for _, op := range cs.GetOperations() {
		fmt.Fprintf(stdout, "  %s\n", protojson.Format(op))
	}
	if g.GetEffects().GetRiskClass() != apiv1.RiskClass_RISK_CLASS_UNSPECIFIED {
		fmt.Fprintf(stdout, "Review: risk %s\n", riskName(g.GetEffects()))
		for _, l := range g.GetEffects().GetReachabilityDiff() {
			fmt.Fprintf(stdout, "  %s\n", l)
		}
	}
	fmt.Fprintln(stdout, "Approvals:")
	for _, s := range g.GetApprovals() {
		ap := &raftv1.Approval{}
		_ = proto.Unmarshal(s.GetBody(), ap)
		fmt.Fprintf(stdout, "  %s %s at %s\n", ap.GetUserId(),
			strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_")),
			time.UnixMilli(ap.GetTimeMs()).UTC().Format(time.RFC3339))
	}
	return 0
}

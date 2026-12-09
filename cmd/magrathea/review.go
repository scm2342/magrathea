//go:build !magrathea_agent

package main

// magrathea admin review (release 0.40, plan 47 §7.2): the access review of the network. show prints the list (the
// text that Magrathea makes from the users with a role) and its hash; confirm <login> confirms the entry of the user
// for the current period (high, only owners; an owner does not confirm the own entry when the network has two or
// more owners).

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
)

// accessReview returns the live access review of the network.
func accessReview(ctx context.Context, c *admin.Client) (*apiv1.Document, error) {
	ds, err := c.Documents(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, s := range ds {
		if d := s.GetDocument(); d.GetType() == consent.TypeAccessReview {
			return c.Document(ctx, d.GetId(), nil)
		}
	}
	return nil, errors.New("the network has no access review (magrathea admin document put -type access-review)")
}

// adminReviewShow is admin review show.
func adminReviewShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			d, err := accessReview(st.ctx, st.c)
			if err != nil {
				return err
			}
			fmt.Fprintf(x.stdout, "%s, version %d, hash %x\n\n%s", cleanLines(d.GetTitle()), d.GetVersion(), d.GetHash(),
				cleanLines(d.GetText()))
			return nil
		}
	}
}

// adminReviewConfirm is admin review confirm <login>.
func adminReviewConfirm(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			d, err := accessReview(st.ctx, st.c)
			if err != nil {
				return err
			}
			users, err := st.c.Users(st.ctx)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetLogin() == fs.Arg(0) })
			if i < 0 {
				return fmt.Errorf("no user %q", fs.Arg(0))
			}
			roles := slices.Sorted(slices.Values(users[i].GetRoles()))
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.ConfirmAccessEntry{DocumentId: d.GetId(),
				Hash: d.GetHash(), UserId: users[i].GetId(), Roles: roles})))
		}
	}
}

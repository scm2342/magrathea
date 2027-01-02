//go:build !magrathea_agent

package main

// magrathea admin proposer (release 0.40, plan 43 §6): the proposers of the network (a CI job that proposes network
// documents of its object types).

import (
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// adminProposerCreate is admin proposer create -name <n> -types <t,…> [-expires <d>] [-out <file>].
func adminProposerCreate(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		name := fs.String("name", "", "the name of the proposer (a DNS label)")
		types := fs.String("types", "", "the object types that it proposes, separated by commas: "+strings.Join(netdoc.Types, ", "))
		expires := durationFlag(fs, "expires", admin.DefaultProposerLife, "the proposer ends after this time (at most 8760h)")
		out := fs.String("out", "", "write the token to this `file` (mode 0600; default: the standard output)")
		return func() error {
			list := splitList(*types)
			if fs.NArg() != 0 || *name == "" || len(list) == 0 {
				return errUsage
			}
			file, err := openTokenFile(*out)
			if err != nil {
				return err
			}
			defer file.close()
			fp, targets, err := st.c.ProposerTargets(st.ctx)
			if err != nil {
				return err
			}
			seed, pub, err := admin.NewProposerSeed()
			if err != nil {
				return err
			}
			id, err := ids.New(ids.Proposer, time.Now())
			if err != nil {
				return err
			}
			op := &raftv1.CreateProposer{Id: id, Name: *name, PublicKey: pub, Types: sortedCopy(list),
				ExpiresMs: time.Now().Add(*expires).UnixMilli()}
			tok, err := admin.EncodeProposerToken(&apiv1.ProposerToken{Version: 1, NetworkId: st.c.NetworkID(),
				NetworkFingerprint: fp, Targets: targets, ProposerId: id, Seed: seed})
			if err != nil {
				return err
			}
			if err := file.write(tok); err != nil {
				return err
			}
			if err := appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op))); err != nil {
				return file.failed(err)
			}
			if file != nil {
				if err := file.commit(tok); err != nil {
					return err
				}
				fmt.Fprintf(x.stdout, "proposer %s (%s): the token is in %s\n", *name, id, file.path)
			} else {
				fmt.Fprintf(x.stdout, "proposer %s (%s). The token (a secret; it is shown only now):\n", *name, id)
				fmt.Fprintln(secretWriter(x.stdout), tok)
			}
			fmt.Fprintln(x.stdout, "The token works when the change set is applied. Give it to the CI as "+
				admin.EnvProposerTokenFile+" or "+admin.EnvProposerToken+".")
			return nil
		}
	}
}

// adminProposerList is admin proposer list.
func adminProposerList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			ps, err := st.c.Proposers(st.ctx)
			if err != nil {
				return err
			}
			if len(ps) == 0 {
				fmt.Fprintln(x.stdout, "No proposers.")
				return nil
			}
			now := time.Now().UnixMilli()
			t := newTable(x.stdout, "PROPOSER", "ID", "STATE", "TYPES", "MADE-BY")
			defer t.flush()
			for _, p := range ps {
				state := "active until " + time.UnixMilli(p.GetExpiresMs()).Local().Format(time.DateOnly)
				switch {
				case p.GetRevokedMs() > 0:
					state = "revoked " + time.UnixMilli(p.GetRevokedMs()).Local().Format(time.DateOnly)
				case p.GetExpiresMs() <= now:
					state = "expired"
				}
				t.row(textsafe.Clean(p.GetName()), p.GetId(), state, textsafe.Clean(strings.Join(p.GetTypes(), ",")),
					textsafe.Clean(p.GetCreatedBy()))
			}
			return nil
		}
	}
}

// adminProposerRevoke is admin proposer revoke <name or ID>: its open proposals end.
func adminProposerRevoke(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			id := fs.Arg(0)
			if !ids.Valid(ids.Proposer, id) {
				ps, err := st.c.Proposers(st.ctx)
				if err != nil {
					return err
				}
				id = ""
				for _, p := range ps {
					if p.GetName() == fs.Arg(0) && p.GetRevokedMs() == 0 {
						id = p.GetId()
					}
				}
				if id == "" {
					return fmt.Errorf("no active proposer %q", fs.Arg(0))
				}
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.RevokeProposer{ProposerId: id})))
		}
	}
}

// sortedCopy is a sorted copy of l.
func sortedCopy(l []string) []string { return slices.Sorted(slices.Values(l)) }

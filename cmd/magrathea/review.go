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
	"io"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/textsafe"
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

// adminBackupKeyHolder is admin backup key-holder <recipient> <login or ->: the holder of a backup recipient (plan 47
// §7.4; high, only owners; "-": none).
func adminBackupKeyHolder(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 2 {
				return errUsage
			}
			op := &raftv1.SetBackupKeyHolder{Recipient: fs.Arg(0)}
			if fs.Arg(1) != "-" {
				users, err := st.c.Users(st.ctx)
				if err != nil {
					return err
				}
				i := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetLogin() == fs.Arg(1) })
				if i < 0 {
					return fmt.Errorf("no user %q", fs.Arg(1))
				}
				op.UserId = users[i].GetId()
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// writeBackupKeys prints the backup recipients with a holder (S-233, SR-2026-12-09b: the recipient through textsafe,
// the challenge only as an age armor; a node does not write control characters to the terminal).
func writeBackupKeys(w io.Writer, keys []*apiv1.BackupKeyState) {
	if len(keys) == 0 {
		fmt.Fprintln(w, "No backup recipient has a holder.")
	}
	for _, k := range keys {
		state := "attested " + time.UnixMilli(k.GetAttestedMs()).Local().Format(time.DateOnly)
		if k.GetAttestedMs() == 0 {
			state = "not attested"
		}
		if k.GetDue() {
			state += ", due"
		}
		fmt.Fprintf(w, "%s  holder %s, %s\n", textsafe.Clean(k.GetRecipient()), cleanLines(k.GetHolder()), state)
		if ch := k.GetChallenge(); len(ch) > 0 {
			if !ageArmor(ch) {
				fmt.Fprintln(w, "The challenge is not an age armor: ignored.")
				continue
			}
			fmt.Fprintf(w, "The challenge (save it, then: age -d -i <key file> <file>):\n%s\n", strings.TrimSpace(string(ch)))
		}
	}
}

// ageArmor reports whether b is one age armor: the header, base64 lines and the footer.
func ageArmor(b []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 3 || lines[0] != "-----BEGIN AGE ENCRYPTED FILE-----" ||
		lines[len(lines)-1] != "-----END AGE ENCRYPTED FILE-----" {
		return false
	}
	for _, l := range lines[1 : len(lines)-1] {
		for _, r := range strings.TrimSuffix(l, "\r") {
			if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=') {
				return false
			}
		}
	}
	return true
}

// consentBackupKey is magrathea consent backup-key show | attest -recipient <r> -code <c> (plan 47 §7.4): the holder
// of a backup recipient decrypts the challenge with the key (age -d) and enters the code (medium: the step-up).
func consentBackupKey(c *admin.Client, x cmdIO, args []string) int {
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea consent backup-key: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fs := flag.NewFlagSet("consent backup-key", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	recipient := fs.String("recipient", "", "attest: the age recipient (age1…)")
	code := fs.String("code", "", "attest: the code that age -d printed")
	yes := fs.Bool("yes", false, "attest without a question (the review is still shown)")
	if len(args) == 0 || fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		fmt.Fprint(x.stderr, consentUsage)
		return 2
	}
	// S-253 (SR-2026-12-10): the review and the question of the other admin commands.
	c.Confirm = reviewer(x.stdout, x.stderr, *yes, true)
	c.ChangeStepUp = changeStepUp(x.stdout)
	switch args[0] {
	case "show":
		st, err := c.BackupStatus(ctx)
		if err != nil {
			return fail(err)
		}
		writeBackupKeys(x.stdout, st.GetKeys())
		return 0
	case "attest":
		if *recipient == "" || *code == "" {
			fmt.Fprint(x.stderr, consentUsage)
			return 2
		}
		if err := appliedTo(x.stdout)(c.Submit(ctx, admin.Op(&raftv1.AttestBackupKey{Recipient: *recipient,
			Code: strings.ToUpper(strings.TrimSpace(*code))}))); err != nil {
			return fail(err)
		}
		if takeProposed(x.stdout) {
			return proposedCode
		}
		return 0
	}
	fmt.Fprint(x.stderr, consentUsage)
	return 2
}

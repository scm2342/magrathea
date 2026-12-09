//go:build !magrathea_agent && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

// magrathea backup verify (release 0.37, plan 44 §3.7): the offline check of a backup file, without a session.

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"filippo.io/age"
	"github.com/scm2342/magrathea/internal/backup"
)

const backupUsage = `usage: magrathea backup verify -fingerprint <network fingerprint> [-identity <age key file>] <file>

verify checks a backup file without the age key: the manifest chain from the network fingerprint, the signature of
the node, the hash of the encrypted data, and the attestations of a majority of the voters. With -identity it also
decrypts the file and checks its content (the checkpoint has the state hash of the header).
`

func backupCommand() *command {
	return &command{name: "backup", usage: backupUsage, subs: []*command{{name: "verify", setup: backupVerifyMain, args: argFile}}}
}

func backupVerifyMain(fs *flag.FlagSet, x cmdIO) func() int {
	fp := fs.String("fingerprint", "", "the network `fingerprint` (64 hex characters; magrathea admin node list shows it)")
	identity := fs.String("identity", "", "optional: the age identity `file` of a backup recipient (decrypt and check the content)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea backup verify: %v\n", err)
			return 1
		}
		if fs.NArg() != 1 || *fp == "" {
			fmt.Fprint(x.stderr, backupUsage)
			return 2
		}
		fingerprint, err := hex.DecodeString(normalHex(*fp))
		if err != nil || len(fingerprint) != 32 {
			return fail(errors.New("-fingerprint: 64 hex digits"))
		}
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return fail(err)
		}
		h, err := backup.VerifyFile(data, fingerprint)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(x.stdout, "The header is good: network %s, node %s (%s), made %s, revision %d, the entries up to %d "+
			"(checkpoint %d), %d of %d voters attested, %d bytes of age data for %d recipients.\n", h.Network, h.NodeName,
			h.GetNodeId(), h.Created.Format(time.RFC3339), h.GetRevision(), h.GetLastIndex(), h.GetCheckpointIndex(),
			h.Attested, h.Voters, h.GetDataSize(), len(h.GetRecipients()))
		if *identity == "" {
			return 0
		}
		f, err := os.Open(*identity)
		if err != nil {
			return fail(err)
		}
		ids, err := age.ParseIdentities(f)
		f.Close()
		if err != nil {
			return fail(err)
		}
		b, _, err := backup.Open(data, ids...)
		if err != nil {
			return fail(err)
		}
		// S-162 (SR-2026-12-05b): the checkpoint is the state in clear: a private directory (0700), removed after.
		tmp, err := os.MkdirTemp("", "magrathea-verify-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(tmp)
		if _, err := backup.Verify(context.Background(), b, tmp); err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, "The content is good: the checkpoint has the state hash of the header.")
		return 0
	}
}

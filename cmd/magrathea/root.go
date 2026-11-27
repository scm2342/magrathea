package main

// magrathea root: the offline root key on the machine of the admin (ADR-0044, F10 of the security review): it
// makes the key, prints its public key, and signs the requests of the detached flow (internal/rootsign).

import (
	"bufio"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/scm2342/magrathea/internal/rootsign"
)

const rootUsage = `usage: magrathea root init|pub|sign
  init [-out magrathea-root.key] [-passphrase-file <file>]
                         make the offline root key on this machine (not on a server node); prints its public key
  pub -root-key <file>   print the public key (for server init -root-pub)
  sign [-root-key <file>] [-yes] [-out <file>] <request file>
                         show what a request of the root signs, ask, and write the signature file
`

func rootCommand() *command {
	return &command{name: "root", usage: rootUsage, subs: []*command{
		leaf("init", rootInit),
		leaf("pub", rootPub),
		{name: "sign", setup: rootSign, args: argFile},
	}}
}

func rootInit(fs *flag.FlagSet, x cmdIO) func() int {
	out := fs.String("out", "magrathea-root.key", "the `file` of the new root key (encrypted, mode 0600)")
	passFile := fs.String("passphrase-file", "", "read the passphrase from this `file` (automation; default: ask two times)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprint(x.stderr, rootUsage)
			return 2
		}
		priv, err := makeRootKey(*out, *passFile, x.stdin, x.stderr)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea root init: %v\n", err)
			return 1
		}
		fmt.Fprintf(x.stdout, "Offline root key: %s. Keep it on this machine or offline (for example on a USB drive in "+
			"a safe), never on a server node.\nPublic key (for magrathea server init -root-pub):\n%s\n", *out,
			rootsign.PublicKeyText(priv.Public().(ed25519.PublicKey)))
		return 0
	}
}

func rootPub(fs *flag.FlagSet, x cmdIO) func() int {
	file := fs.String("root-key", "", "the offline root key `file`")
	passFile := fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: ask)")
	return func() int {
		if *file == "" || fs.NArg() != 0 {
			fmt.Fprint(x.stderr, rootUsage)
			return 2
		}
		priv, err := loadRootKey(*file, *passFile, x.stderr)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea root pub: %v\n", err)
			return 1
		}
		fmt.Fprintln(x.stdout, rootsign.PublicKeyText(priv.Public().(ed25519.PublicKey)))
		return 0
	}
}

func rootSign(fs *flag.FlagSet, x cmdIO) func() int {
	file := fs.String("root-key", "magrathea-root.key", "the offline root key `file`")
	passFile := fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: ask)")
	yes := fs.Bool("yes", false, "sign without a question (the description is still shown)")
	out := fs.String("out", "", "the signature `file` (default: the request file with .sig)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea root sign: %v\n", err)
			return 1
		}
		if fs.NArg() != 1 {
			fmt.Fprint(x.stderr, rootUsage)
			return 2
		}
		text, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return fail(err)
		}
		r, err := rootsign.ParseRequest(string(text))
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, "The request asks the offline root to sign:")
		for _, l := range rootsign.Describe(r) {
			fmt.Fprintln(x.stdout, "  "+l)
		}
		if !*yes {
			fmt.Fprint(x.stdout, "Sign it? [y/N] ")
			line, _ := bufio.NewReader(x.stdin).ReadString('\n')
			if strings.TrimSpace(strings.ToLower(line)) != "y" {
				fmt.Fprintln(x.stdout, "Not signed.")
				return 1
			}
		}
		priv, err := loadRootKey(*file, *passFile, x.stderr)
		if err != nil {
			return fail(err)
		}
		sig, err := rootsign.Sign(r, priv)
		if err != nil {
			return fail(err)
		}
		dest := *out
		if dest == "" {
			dest = fs.Arg(0) + ".sig"
		}
		if err := os.WriteFile(dest, []byte(sig), 0o600); err != nil {
			return fail(err)
		}
		fmt.Fprintf(x.stdout, "Signature: %s (copy it back to the command that waits for it)\n", dest)
		return 0
	}
}

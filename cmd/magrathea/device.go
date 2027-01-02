package main

// magrathea device prove (release 0.60, plan 79 §4.11, ADR-0105 item 11): the proof of the device ID for another
// system (the audience) through the agent socket. The first proof for an audience needs the consent of the user: the
// command shows the audience and asks (or -yes in a script); -forget withdraws the consent.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/textsafe"
	"github.com/scm2342/magrathea/pkg/deviceproof"

	"golang.org/x/term"
)

const deviceUsage = "usage: magrathea device prove -audience <name> -data <hex> -nonce <hex> [-yes]\n" +
	"         [-socket <agent socket>]\n" +
	"       magrathea device prove -forget <audience> [-socket <agent socket>]\n" +
	"The proof (MGD1:…) shows another system (the audience) the ID of this device. The other system gives the data (the\n" +
	"SHA-256 of its own value, 64 hex digits) and a new nonce (16 to 64 bytes in hex); it verifies the proof with\n" +
	"magrathea gatekeeper verify-proof or the Go package pkg/deviceproof. The first proof for an audience needs your\n" +
	"consent.\n"

// deviceCommand is `magrathea device`.
func deviceCommand() *command {
	return &command{name: "device", usage: deviceUsage, subs: []*command{{name: "prove", usage: deviceUsage,
		setup: deviceProveMain}}}
}

func deviceProveMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	audience := fs.String("audience", "", "the `name` of the other system (a DNS label: a-z, 0-9 and -)")
	dataHex := fs.String("data", "", "the data of the other system: a SHA-256 in `hex` (64 digits)")
	nonceHex := fs.String("nonce", "", "the nonce of the other system in `hex` (16 to 64 bytes)")
	yes := fs.Bool("yes", false, "consent to proofs for the audience without a question (a script of root)")
	forget := fs.String("forget", "", "withdraw the consent to proofs for the `audience`")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea device prove: %s\n", textsafe.CleanLines(err.Error())) // also of a server node
			return exitCode(err)
		}
		if fs.NArg() != 0 || (*forget != "") == (*audience != "") {
			fmt.Fprint(x.stderr, deviceUsage)
			return codeUsage
		}
		ctx, cancel := deadline(time.Minute)
		defer cancel()
		s, err := devclient.DialSocket(ctx, frontendSocket(*socket))
		if err != nil {
			return fail(socketErr(frontendSocket(*socket), err))
		}
		if *forget != "" {
			removed, err := s.ForgetProofAudience(ctx, *forget)
			if err != nil {
				return fail(err)
			}
			if j := jsonResult(x.stdout); j != nil {
				j.set("removed", removed)
			}
			if removed {
				fmt.Fprintf(x.stdout, "The consent to proofs for %s is withdrawn.\n", *forget)
			} else {
				fmt.Fprintf(x.stdout, "This device had no consent to proofs for %s.\n", *forget)
			}
			return 0
		}
		data, err1 := hex.DecodeString(*dataHex)
		nonce, err2 := hex.DecodeString(*nonceHex)
		if err := errors.Join(err1, err2); err != nil {
			return fail(errors.New("-data and -nonce are hex"))
		}
		if err := deviceproof.CheckRequest(*audience, data, nonce); err != nil {
			return fail(err)
		}
		r, err := s.ProveDevice(ctx, *audience, data, nonce, false)
		if err != nil {
			return fail(err)
		}
		if r.GetConsentNeeded() {
			if !*yes {
				f, isFile := x.stdin.(*os.File)
				if !isFile || !term.IsTerminal(int(f.Fd())) {
					return fail(fmt.Errorf("the first proof for %s needs your consent: run the command in a terminal, or "+
						"give -yes", *audience))
				}
				fmt.Fprintf(x.stderr, "The system %q asks for a proof of the ID of this device. With the proof, it knows "+
					"which device of the network it talks to, also later. Give proofs for %q now and later (until "+
					"magrathea device prove -forget %s)? [y/N] ", *audience, *audience, *audience)
				line, _ := askString(bufio.NewReader(x.stdin))
				if !isYes(line) {
					return fail(errors.New("no consent: no proof"))
				}
			}
			if r, err = s.ProveDevice(ctx, *audience, data, nonce, true); err != nil {
				return fail(err)
			}
		}
		if j := jsonResult(x.stdout); j != nil {
			j.set("proof", r.GetProof())
			j.set("voters", r.GetVoters())
			j.set("missing_voters", r.GetMissingVoters())
		}
		if m := r.GetMissingVoters(); len(m) > 0 {
			fmt.Fprintf(x.stderr, "Note: the voters %s did not sign the key of this device (an older voter signs none); "+
				"the proof has the statements of the others.\n", textsafe.Clean(strings.Join(m, ", ")))
		}
		fmt.Fprintln(x.stdout, r.GetProof())
		return 0
	}
}

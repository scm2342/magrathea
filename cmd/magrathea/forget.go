package main

// magrathea forget (release 0.33, plan 41 §2.2, ADR-0066, ADR-0070 P-02, P-07, P-12): "Forget network" through the
// agent socket. The user types the name of the network; the agent sends the self-revocation and deletes its state.
// When no node took it, a second confirmation deletes the state on this host only, and the signed text goes to an
// admin (magrathea admin device left).

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/gateway"

	"golang.org/x/term"
)

func forgetMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	network := fs.String("network", "", "the name of the network, as the confirmation (for scripts; else the command asks)")
	local := fs.Bool("local", false, "when no node takes the revocation: delete the state on this host without a second question")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea forget: %v\n", err)
			return 1
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea forget [-network <name>] [-local] [-socket <agent socket>]")
			return 2
		}
		in := bufio.NewReader(x.stdin)
		// Questions only in a terminal: stdin and stdout (the console of a test driver or of a script is stdin
		// only; a question there would read the next input of the script).
		f, isFile := x.stdin.(*os.File)
		o, outFile := x.stdout.(*os.File)
		interactive := isFile && outFile && term.IsTerminal(int(f.Fd())) && term.IsTerminal(int(o.Fd()))
		if *network == "" && !interactive {
			return fail(errors.New("-network <name> is necessary without a terminal"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		s, err := devclient.DialSocket(ctx, frontendSocket(*socket))
		if err != nil {
			return fail(err)
		}
		st, err := s.Status(ctx)
		if err != nil {
			return fail(err)
		}
		name := *network
		if name == "" {
			fmt.Fprintf(x.stdout, "Forget the network %q on this host (device %s).\n", st.GetNetworkName(), st.GetDeviceName())
			fmt.Fprintln(x.stdout, "The device is revoked in the network, and the agent deletes its keys, certificates and "+
				"configuration. If this host is a subnet gateway or an exit node, the routes of the other devices through "+
				"it stop. A new join is necessary to use a network again.")
			fmt.Fprint(x.stderr, "Type the name of the network to confirm (-network <name> in scripts): ")
			line, _ := in.ReadString('\n')
			name = strings.TrimSpace(line)
		}
		res, err := s.Forget(ctx, name, false)
		if err != nil {
			return fail(err)
		}
		if !res.GetDeleted() {
			fmt.Fprintf(x.stdout, "The revocation was not sent: %s\n", res.GetError())
			if !*local {
				if !interactive {
					printStatement(x, res.GetStatement())
					return fail(errors.New("the state stays; -local deletes it on this host only"))
				}
				fmt.Fprint(x.stderr, "Delete the network on this host only? The device stays in the network until an "+
					"admin revokes it. [y/N] ")
				line, _ := in.ReadString('\n')
				if !isYes(line) {
					printStatement(x, res.GetStatement())
					fmt.Fprintln(x.stdout, "Nothing deleted.")
					return 1
				}
			}
			if res, err = s.Forget(ctx, name, true); err != nil {
				return fail(err)
			}
			printStatement(x, res.GetStatement())
		}
		if f, err := sessionFile(); err == nil { // S-76: the session of this user belongs to the deleted device
			_ = os.Remove(f)
		}
		if res.GetRevoked() {
			fmt.Fprintln(x.stdout, "Revoked: the device left the network.")
		}
		fmt.Fprintln(x.stdout, "Deleted: the state of the network on this host. The agent starts again in the mode "+
			"\"not joined\" (magrathea join, or the guided onboarding).")
		if j := res.GetJoinFile(); j != "" {
			fmt.Fprintf(x.stdout, "The join file %s stays; root must delete it (the marker \"forgotten\" stops its join "+
				"until a new join).\n", j)
		}
		if res.GetHostRulesStay() {
			fmt.Fprintln(x.stdout, gateway.HostRulesStayText)
		}
		return 0
	}
}

// printStatement shows the signed self-revocation for an admin (P-12).
func printStatement(x cmdIO, statement string) {
	if statement == "" {
		return
	}
	fmt.Fprintln(x.stdout, "Give this text to an admin of the network; it revokes the device "+
		"(magrathea admin device left <text>). The text stays valid: whoever sends it revokes this device, also "+
		"later; keep it private while you keep the device:")
	fmt.Fprintln(x.stdout, statement)
}

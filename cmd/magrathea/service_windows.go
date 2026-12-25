package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/svcstop"
	"github.com/scm2342/magrathea/internal/winpipe"
)

// serviceMain runs `magrathea service` on Windows (plan 52 §4, question 417): the service Magrathea as LocalSystem. It
// runs Nebula (wintun needs the rights of SYSTEM) while serviceNebulaWanted (the switch of ADR-0066), and stops it
// through the end of its input. The agent is the other service (MagratheaAgent, its virtual account): a crash of the
// agent does not stop Nebula (ADR-0009), and the service control manager starts each service again.
func serviceMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", defaultAgentDir, agentDirHelp)
	nebulaSock := fs.String("nebula-socket", defaultNebulaSocket, "the control socket of Nebula")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea service: %v\n", err)
			return exitCode(err)
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea service [-dir <folder>] (the service Magrathea of magrathea install runs it)")
			return 2
		}
		sid, _, err := processUser()
		if err != nil {
			return fail(err)
		}
		if sid != winpipe.SIDSystem {
			return fail(errors.New("only the service Magrathea (LocalSystem) runs it: magrathea install registers it"))
		}
		if err := secureStateFolders(); err != nil {
			return fail(err)
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		log := slog.New(slog.NewTextHandler(x.stderr, nil)).With("component", "service")
		n := &stdinChild{path: self, args: []string{"nebula", "-config", filepath.Join(*dir, "current", "nebula.yml")},
			// The DPAPI blob of the wrapping key nebula-key (plan 52 §4): the agent makes it in the state folder.
			env: append(os.Environ(), "RUNTIME_DIRECTORY="+nebulaRunDir(*nebulaSock), serviceParentEnv(),
				nebularun.DPAPIKeyEnv+"="+filepath.Join(*dir, agent.DPAPINebulaKey)),
			dir: *dir, out: x.stderr, log: log, grace: 15 * time.Second,
			// The NRPT rule of a Nebula that did not stop through its input (plan 52 step f): the keeper of Nebula
			// removes it at a normal stop.
			stopped: func() {
				if err := (hostdns.RegistryNRPT{Key: hostdns.NRPTKey}).Delete(); err != nil {
					log.Warn("the NRPT rule stays", "error", err)
				}
			}}
		// S-393: a rule of an unclean end (a power loss) sends the names of the zone to the overlay address until Nebula
		// runs; the keeper of the new Nebula sets it again.
		n.stopped()
		ctx, stop := svcstop.NotifyContext(context.Background())
		defer stop()
		log.Info("magrathea service started", "dir", *dir)
		var want nebulaWant // S-394: the two renames of current
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				n.stop()
				log.Info("magrathea service stopped")
				return 0
			case <-tick.C:
				n.ensure(want.wanted(*dir, n.running(), time.Now()))
			}
		}
	}
}

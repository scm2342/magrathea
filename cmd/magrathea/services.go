package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/devservice/runner"
	"github.com/scm2342/magrathea/internal/nebularun"
)

// servicesCommand is magrathea services (plan 61 §8): the services of this device. The unit magrathea-services runs
// `supervise`; it starts `run` for each service. The command is not `service`: that is the supervisor of a device
// without systemd.
func servicesCommand() *command {
	c := group("services", leaf("supervise", servicesSuperviseMain), leaf("run", servicesRunMain))
	c.usage = "usage: magrathea services supervise [-dir <dir>] | services run\n" +
		"  supervise  run the proxies of the services of this device: one process for each service (the unit " +
		"magrathea-services)\n" +
		"  run        run the proxy of one service (supervise starts it and gives it the configuration)\n"
	return c
}

func servicesSuperviseMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", "/var/lib/magrathea", "the data `directory` of the agent")
	noLandlock := fs.Bool("without-landlock", false, "run the proxies also on a kernel without Landlock (each proxy "+
		"process can then read the files of the unit, for example the keys of the other services)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea services supervise [-dir <dir>] [-without-landlock]")
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services supervise:", err)
			return 1
		}
		// R-06 of plan 61: the keys of the services are encrypted with services-key; without the credentials of a
		// unit, plain files.
		var wrap []byte
		if cred := os.Getenv("CREDENTIALS_DIRECTORY"); cred != "" {
			if wrap, err = os.ReadFile(filepath.Join(cred, devservice.CredServicesKey)); err != nil {
				fmt.Fprintln(x.stderr, "magrathea services supervise: the credential:", err)
				return 1
			}
		}
		var args []string
		if *noLandlock {
			args = append(args, "-without-landlock")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		err = runner.Supervise(ctx, runner.SuperviseOptions{DataDir: *dir, ConfigDir: filepath.Join(*dir, "current"),
			KeysDir: filepath.Join(*dir, devservice.KeysDir), WrapKey: wrap, Exe: exe, RunArgs: args,
			Log: nebularun.NewLogger(x.stdout)})
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services supervise:", err)
			return 1
		}
		return 0
	}
}

func servicesRunMain(fs *flag.FlagSet, x cmdIO) func() int {
	noLandlock := fs.Bool("without-landlock", false, "run also on a kernel without Landlock")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea services run [-without-landlock] (the configuration on the standard input)")
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		err := runner.Run(ctx, x.stdin, runner.Options{Build: nebulaVersion, Log: nebularun.NewLogger(x.stdout),
			WithoutLandlock: *noLandlock})
		switch {
		case errors.Is(err, runner.ErrRestart):
			fmt.Fprintln(x.stderr, "magrathea services run:", err)
			return runner.ExitRestart
		case err != nil:
			fmt.Fprintln(x.stderr, "magrathea services run:", err)
			return 1
		}
		return 0
	}
}

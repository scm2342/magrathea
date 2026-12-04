//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/godbus/dbus/v5"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/nmplugin"
)

const nmPluginUsage = `usage: magrathea nm-plugin [-socket <agent socket>] [-bus-name <name>]

The NetworkManager VPN plugin (release 0.36, ADR-0072). NetworkManager starts it (as root, through the link
nm-magrathea-service of the package); do not start it yourself. Connect and disconnect in the menu of the desktop
are the switch of "magrathea connect" and "magrathea disconnect"; the tray adds the profile.
`

func nmPluginMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", defaultSocket, "agent socket `file`")
	busName := fs.String("bus-name", nmplugin.BusName, "the D-Bus `name` (NetworkManager gives it for more connections)")
	fs.Usage = func() {
		fmt.Fprint(x.stderr, nmPluginUsage)
		fs.PrintDefaults()
	}
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprint(x.stderr, nmPluginUsage)
			return 2
		}
		log := slog.New(slog.NewTextHandler(x.stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "nm-plugin")
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		conn, err := dbus.ConnectSystemBus()
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea nm-plugin: the system bus: %v\n", err)
			return 1
		}
		defer conn.Close()
		dial := func(ctx context.Context) (nmplugin.Agent, error) { return devclient.DialSocket(ctx, *socket) }
		if err := nmplugin.Serve(ctx, conn, *busName, dial, log); err != nil && ctx.Err() == nil {
			fmt.Fprintf(x.stderr, "magrathea nm-plugin: %v\n", err)
			return 1
		}
		return 0
	}
}

func nmPluginCommand() *command {
	return &command{name: "nm-plugin", setup: nmPluginMain, usage: nmPluginUsage, hidden: true}
}

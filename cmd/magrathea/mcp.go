package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	magmcp "github.com/scm2342/magrathea/internal/mcp"
)

// mcpMain runs `magrathea mcp` (plans/22): the MCP server through stdio, for an AI tool on this device. stdout is
// only for the protocol; messages go to stderr.
func mcpMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+"; the key in -dir if this user can read it)")
	local := fs.Bool("local", false, "only the state of this device, without a login (question 92)")
	show := fs.String("show", "", "show more fields to the AI: names (the display names of users)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	shown := map[string]bool{}
	for _, f := range splitList(*show) {
		if f != "names" {
			fmt.Fprintf(stderr, "magrathea mcp: -show %q: only names\n", f)
			return 2
		}
		shown[f] = true
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea mcp: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := magmcp.NewServer(c, magmcp.Options{Version: Version, Local: *local, Show: shown})
	if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "magrathea mcp: %v\n", err)
		return 1
	}
	return 0
}

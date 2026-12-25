//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	magmcp "github.com/scm2342/magrathea/internal/mcp"
)

// mcpMain runs `magrathea mcp` (plans/22): the MCP server through stdio, for an AI tool on this device. stdout is
// only for the protocol; messages go to stderr.
func mcpMain(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", clientDefaultDir(), dirHelp)
	socket := fs.String("socket", "", socketHelpClient)
	local := fs.Bool("local", false, "only the state of this device, without a login")
	show := fs.String("show", "", "show more fields to the AI: names (the display names of users, the claimed name of an "+
		"access request), email (the email addresses of users, the claimed email address of an access request, and the "+
		"key of the IdP account of a user)")
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		shown := map[string]bool{}
		for _, f := range splitList(*show) {
			if f != "names" && f != "email" {
				fmt.Fprintf(stderr, "magrathea mcp: -show %q: only names and email\n", f)
				return 2
			}
			shown[f] = true
		}
		c, err := openClient(*dir, *socket)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea mcp: %v\n", err)
			return exitCode(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		s := magmcp.NewServer(c, magmcp.Options{Version: Version, Local: *local, Show: shown,
			RulesTest: identityRulesTest}) // plan 55 §7: the CEL of this binary
		if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "magrathea mcp: %v\n", err)
			return exitCode(err)
		}
		return 0
	}
}

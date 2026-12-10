//go:build !magrathea_agent

package main

import (
	"flag"
	"slices"
)

// socketHelpClient is -socket of a command that uses openClient (only the full build has these commands).
const socketHelpClient = "agent socket `file` (default: the agent of magrathea up, else the key in -dir when this " +
	"user can read it, else " + defaultSocket + ")"

// showOnly hides the flags of fs that are not in names from the help and the completion (the commands of the full
// build share flag sets).
func showOnly(fs *flag.FlagSet, names ...string) {
	h := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if !slices.Contains(names, f.Name) {
			h[f.Name] = true
		}
	})
	hiddenFlags[fs] = h
}

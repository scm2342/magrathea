package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Plan 67 B22, CLI-17: each duration flag is a durationFlag: one format for the default in the help (24h, 12h, 30d;
// not 12h0m0s), and each accepts days.
func TestDurationFlags(t *testing.T) {
	var walk func(c *command, path string)
	walk = func(c *command, path string) {
		if c.setup != nil && !c.raw {
			fs := flag.NewFlagSet(path, flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			c.setup(fs, cmdIO{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard})
			fs.VisitAll(func(f *flag.Flag) {
				if fmt.Sprintf("%T", f.Value) == "*flag.durationValue" {
					t.Errorf("%s -%s: fs.Duration (default %s); use durationFlag", path, f.Name, f.DefValue)
				}
			})
		}
		for _, s := range c.subs {
			walk(s, path+" "+s.name)
		}
	}
	walk(commands(), "magrathea")
	for in, want := range map[string]string{"12h": "12h", "30d": "30d", "90m": "1h30m", "0": "0s"} {
		var v durationValue
		if err := v.Set(in); err != nil || v.String() != want {
			t.Errorf("%s: %q %v (want %s)", in, v.String(), err, want)
		}
	}
}

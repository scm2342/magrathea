//go:build !magrathea_agent

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/scm2342/magrathea/internal/errtext"
)

// The helpers of the commands that the minimal build (magrathea_agent) does not have.

// renamedFlag registers the old name of a renamed flag (plan 67 B22): it is not in the help and the completion, and it
// gives an error with the new name for one release (as the renamed commands).
func renamedFlag(fs *flag.FlagSet, old, name string) {
	fs.Func(old, "the old name of -"+name, func(string) error {
		return fmt.Errorf("the flag has a new name: -%s", name)
	})
	if hiddenFlags[fs] == nil {
		hiddenFlags[fs] = map[string]bool{}
	}
	hiddenFlags[fs][old] = true
}

// renamedCommand is the old form of a renamed command (renames): no flags, all words are its arguments.
func renamedCommand(name string) *command {
	return &command{name: name, hidden: true, raw: true, renamed: true}
}

// addRenamed adds the old forms of renames below root (the commands with the path prefix) as hidden commands: an old
// form whose parent is itself an old form needs no command (renamedError reads its word).
func addRenamed(root *command, prefix string) {
	for old := range renames {
		rest, ok := strings.CutPrefix(old, prefix+" ")
		if !ok {
			continue
		}
		words := strings.Fields(rest)
		parent := root
		for _, w := range words[:len(words)-1] {
			if parent = parent.sub(w); parent == nil {
				break
			}
		}
		if parent != nil && !parent.renamed && parent.sub(words[len(words)-1]) == nil {
			parent.subs = append(parent.subs, renamedCommand(words[len(words)-1]))
		}
	}
}

// yesBelow registers the flag -yes (in p) also on each command below c that has a function, and lets their flags
// follow the arguments: -yes before and after the subcommand (question 578). p is not the variable of the -yes of c:
// the setup of a flag sets its default.
func yesBelow(c *command, p *bool, usage string) {
	for _, s := range c.subs {
		yesBelow(s, p, usage)
		if s.setup == nil || s.renamed {
			continue
		}
		inner := s.setup
		s.setup = func(fs *flag.FlagSet, x cmdIO) func() int {
			run := inner(fs, x)
			if fs.Lookup("yes") == nil {
				fs.BoolVar(p, "yes", false, usage)
				if hiddenFlags[fs] == nil { // the help shows -yes at the parent command
					hiddenFlags[fs] = map[string]bool{}
				}
				hiddenFlags[fs]["yes"] = true
			}
			return run
		}
		s.interspersed = true
	}
}

// withValues sets the completion values of the flags of c.
func withValues(values map[string][]string, c *command) *command {
	c.values = values
	return c
}

// deadline is the deadline of a command: also the end of the context of its caller (x.ctx; the TUI cancels a read of
// its palette with esc).
func (x cmdIO) deadline(d time.Duration) (context.Context, context.CancelFunc) {
	return deadlineIn(x.ctx, d)
}

// askPassword reads a secret from the terminal without echo.
func askPassword(fd int) ([]byte, error) {
	defer asking()()
	return term.ReadPassword(fd)
}

// cliText is the text of the error of a command: the text of errtext, or the text of socketErr as it is.
func cliText(err error) string {
	var se socketError
	if errors.As(err, &se) {
		return err.Error()
	}
	return errtext.Text(err, errtext.CLI)
}

// jsonChange sets the result "change" of a change set (with -json): state (applied, proposed, refused, signing, or a
// state of a change set), and change_set, revision, needs, guard when they are known.
func jsonChange(w io.Writer, v map[string]any) {
	if j := jsonResult(w); j != nil {
		j.set("change", v)
	}
}

// protoJSON is a list of protobuf messages in their JSON form (the field names of the .proto files; a field with its
// zero value is absent; a 64-bit number is a string).
func protoJSON[T proto.Message](l []T) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(l))
	for _, m := range l {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
		if err != nil {
			b = []byte("null")
		}
		out = append(out, b)
	}
	return out
}

// terminalOf is the terminal of the output w for a question: the file of w, or with -json the standard error (the
// lines go there too). nil: no terminal file.
func terminalOf(w io.Writer) *os.File {
	if j, ok := w.(*jsonOut); ok {
		w = j.tee
		if j.direct {
			w = j.out
		}
	}
	f, _ := w.(*os.File)
	return f
}

const loginUsage = `usage: magrathea login [-user <login>] [-recovery | -webauthn | -idp <name> [-device | -web]] [-step-up]

Log in as an admin or a user on this device: with the password and the TOTP code, a recovery code, a passkey, or an
identity provider. -step-up renews the step-up of the current session.
`

const logoutUsage = `usage: magrathea logout

End the session of this user on this device.
`

const whoamiUsage = `usage: magrathea whoami

Show the user of the session on this device and its roles.
`

const guiUsage = `usage: magrathea gui [-no-browser] [-idle-stop <duration>]

Start the local web GUI of this device (only on localhost) and open it in the browser: this device and, after the
login, all admin pages.
`

const tuiUsage = `usage: magrathea tui [-interval <duration>]

Start the terminal frontend: this device and the daily administration. ? shows the keys.
`

const mcpUsage = `usage: magrathea mcp [-local] [-show names,email]

Start the MCP server for an AI tool through stdio. Changes are proposals that a person approves. -local gives only the
tools of this device, without a login.
`

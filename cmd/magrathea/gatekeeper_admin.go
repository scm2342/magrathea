//go:build !magrathea_agent

package main

// magrathea admin gatekeeper and admin device exempt|unexempt (release 0.60, plan 79 §4.7, §4.10): the gatekeepers of
// the network (a device management system that restricts the devices of its scope with signed verdicts) and the
// exemptions of the devices.

import (
	"flag"
	"fmt"
	"io"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// gatekeeperFlags are the flags of the settings of admin gatekeeper create and set.
type gatekeeperFlags struct {
	name, group, profile, mode, help                     *string
	fresh, grace, joinGrace, expires                     *time.Duration
	brakeCount, brakePercent, windowCount, windowPercent *uint
	presence                                             *bool
	destinations                                         listFlag
}

// newGatekeeperFlags defines the flags. create has the defaults of a new gatekeeper; set keeps each value that the
// command does not give.
func newGatekeeperFlags(fs *flag.FlagSet, create bool) *gatekeeperFlags {
	f := &gatekeeperFlags{}
	keep := func(s string) string {
		if create {
			return s
		}
		return s + " (default: keep)"
	}
	var (
		fresh, grace, ex time.Duration
		bc, bp, wc, wp   uint
		mode             string
	)
	if create {
		f.name = fs.String("name", "", "the name of the gatekeeper (a DNS label; it does not change)")
		fresh, grace, ex = admin.DefaultGatekeeperFresh, admin.DefaultGatekeeperGrace, admin.DefaultGatekeeperLife
		bc, bp, wc, wp, mode = admin.DefaultBrakeCount, admin.DefaultBrakePercent, admin.DefaultWindowCount,
			admin.DefaultWindowPercent, "verdict"
	}
	f.group = fs.String("group", "", keep("the scope: the devices of this group (directly, of its users and of its profiles)"))
	f.profile = fs.String("profile", "", keep("the scope: the devices of this profile"))
	f.mode = fs.String("mode", mode, keep("verdict: only a restrict verdict restricts; required: a device also needs a "+
		"current ok verdict"))
	f.fresh = durationFlag(fs, "fresh", fresh, keep("the mode required: an ok verdict is current for this time (1h to 30d)"))
	f.grace = durationFlag(fs, "grace", grace, keep("the mode required: the grace period after the notice (1d to 30d)"))
	f.joinGrace = durationFlag(fs, "join-grace", 0, keep("the mode required: a new device has no cause for this time "+
		"after its join (at most 7d; default none)"))
	f.brakeCount = fs.Uint("brake-count", bc, keep("the brake of one hour: at most this many new causes (1 to 100)"))
	f.brakePercent = fs.Uint("brake-percent", bp, keep("the brake of one hour: or this percent of the scope, if larger (0 to 20)"))
	f.windowCount = fs.Uint("window-count", wc, keep("the brake of 72 hours: at most this many new causes (1 to 500)"))
	f.windowPercent = fs.Uint("window-percent", wp, keep("the brake of 72 hours: or this percent of the scope, if "+
		"larger (0 to 50)"))
	f.help = fs.String("help-text", "", keep("the help for the user of a restricted device (plain text, at most 200 characters)"))
	f.expires = durationFlag(fs, "expires", ex, keep("the gatekeeper ends after this time (at most 365d)"))
	f.presence = fs.Bool("presence", false, keep("the gatekeeper can read when the server nodes last saw the devices "+
		"of its scope (critical; the view of the connected devices must be on)"))
	fs.Var(&f.destinations, "destination", keep("a destination for the repair that a device with only causes of "+
		"gatekeepers can reach: "+admin.DestinationSyntax+" (repeat it, at most 8; none: no destination; a new "+
		"destination is critical)"))
	return f
}

// spec is the spec of the flags: create gives each value; set gives only the flags of the command line.
func (f *gatekeeperFlags) spec(fs *flag.FlagSet, create bool) admin.GatekeeperSpec {
	given := map[string]bool{}
	fs.Visit(func(x *flag.Flag) { given[x.Name] = true })
	use := func(name string) bool { return create || given[name] }
	s := admin.GatekeeperSpec{Group: *f.group, Profile: *f.profile, Mode: *f.mode}
	if f.name != nil {
		s.Name = *f.name
	}
	dur := func(name string, v *time.Duration) *time.Duration {
		if !use(name) {
			return nil
		}
		d := *v
		return &d
	}
	s.Fresh, s.Grace, s.JoinGrace, s.Expires = dur("fresh", f.fresh), dur("grace", f.grace),
		dur("join-grace", f.joinGrace), dur("expires", f.expires)
	num := func(name string, v *uint) *uint32 {
		if !use(name) {
			return nil
		}
		n := uint32(*v)
		return &n
	}
	s.BrakeCount, s.BrakePercent = num("brake-count", f.brakeCount), num("brake-percent", f.brakePercent)
	s.WindowCount, s.WindowPercent = num("window-count", f.windowCount), num("window-percent", f.windowPercent)
	if use("help-text") {
		h := *f.help
		s.Help = &h
	}
	if use("presence") {
		p := *f.presence
		s.Presence = &p
	}
	if len(f.destinations) > 0 {
		s.Destinations = f.destinations
	}
	return s
}

// gatekeeperAdmin is admin gatekeeper create|list|show|set|rotate|pause|resume|revoke|held|decide.
func gatekeeperAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			gf          *gatekeeperFlags
			out         *string
			apply, drop *bool
		)
		switch verb {
		case "create", "set":
			gf = newGatekeeperFlags(fs, verb == "create")
		case "decide":
			apply = fs.Bool("apply", false, "apply the held causes (high; over the limit of 72 hours: an owner)")
			drop = fs.Bool("drop", false, "drop the held causes (low)")
		}
		if verb == "create" || verb == "rotate" {
			out = fs.String("out", "", "write the token to this `file` (mode 0600; default: the standard output)")
		}
		return func() error {
			ctx, c, w := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list", "held":
				if len(args) > 1 || (verb == "list" && len(args) != 0) {
					return errUsage
				}
				l, err := c.Gatekeepers(ctx)
				if err != nil {
					return err
				}
				if verb == "held" {
					return gatekeeperHeld(w, l, args)
				}
				if j := jsonResult(w); j != nil {
					j.set("gatekeepers", protoJSON(l.GetGatekeepers()))
					j.set("exemptions", protoJSON(l.GetExemptions()))
					j.set("enabled", l.GetEnabled())
					return nil
				}
				gatekeeperListText(w, l)
				return nil
			case "create":
				if len(args) != 0 || *gf.name == "" || (*gf.group == "") == (*gf.profile == "") {
					return errUsage
				}
				file, err := openTokenFile(*out)
				if err != nil {
					return err
				}
				defer file.close()
				op, seed, err := c.CreateGatekeeperOp(ctx, gf.spec(fs, true))
				if err != nil {
					return err
				}
				tok, err := c.GatekeeperToken(ctx, op.GetId(), seed) // the agent gives the targets: before the change
				if err != nil {
					return err
				}
				if err := file.write(tok); err != nil {
					return err
				}
				if err := appliedTo(w)(c.Submit(ctx, admin.Op(op))); err != nil {
					return file.failed(err)
				}
				return gatekeeperTokenOut(w, file, "gatekeeper "+op.GetName()+" ("+op.GetId()+")", tok)
			}
			if len(args) != 1 {
				return errUsage
			}
			switch verb {
			case "show":
				l, err := c.Gatekeepers(ctx)
				if err != nil {
					return err
				}
				g, err := admin.FindGatekeeper(l, args[0])
				if err != nil {
					return err
				}
				if j := jsonResult(w); j != nil {
					j.set("gatekeeper", protoJSON([]*apiv1.GatekeeperInfo{g})[0])
					return nil
				}
				gatekeeperText(w, g)
				return nil
			case "set":
				op, err := c.SetGatekeeperOp(ctx, args[0], gf.spec(fs, false))
				if err != nil {
					return err
				}
				return appliedTo(w)(c.Submit(ctx, admin.Op(op)))
			case "rotate":
				file, err := openTokenFile(*out)
				if err != nil {
					return err
				}
				defer file.close()
				op, seed, err := c.RotateGatekeeperKeyOp(ctx, args[0])
				if err != nil {
					return err
				}
				tok, err := c.GatekeeperToken(ctx, op.GetGatekeeperId(), seed)
				if err != nil {
					return err
				}
				if err := file.write(tok); err != nil {
					return err
				}
				if err := appliedTo(w)(c.Submit(ctx, admin.Op(op))); err != nil {
					return file.failed(err)
				}
				return gatekeeperTokenOut(w, file, "the new key of the gatekeeper "+args[0], tok)
			case "decide":
				if *apply == *drop {
					return errUsage
				}
				action := "drop"
				if *apply {
					action = "apply"
				}
				op, err := c.GatekeeperOp(ctx, args[0], action)
				if err != nil {
					return err
				}
				return appliedTo(w)(c.Submit(ctx, op))
			}
			op, err := c.GatekeeperOp(ctx, args[0], verb) // pause, resume, revoke
			if err != nil {
				return err
			}
			return appliedTo(w)(c.Submit(ctx, op))
		}
	}
}

// gatekeeperTokenOut gives the token one time: the file gets its name, or the token goes to the standard output as a
// secret.
func gatekeeperTokenOut(w io.Writer, file *tokenFile, what, tok string) error {
	if file != nil {
		if err := file.commit(tok); err != nil {
			return err
		}
		fmt.Fprintf(w, "%s: the token is in %s\n", what, file.path)
	} else {
		fmt.Fprintf(w, "%s. The token (a secret; it is shown only now):\n", what)
		fmt.Fprintln(secretWriter(w), tok)
	}
	fmt.Fprintln(w, "The token works when the change set is applied. Give it to the device management system as "+
		admin.EnvGatekeeperTokenFile+" or "+admin.EnvGatekeeperToken+" (magrathea gatekeeper).")
	return nil
}

// gatekeeperListText writes the table of the gatekeepers and the exemptions.
func gatekeeperListText(w io.Writer, l *apiv1.ListGatekeepersResponse) {
	if !l.GetEnabled() {
		fmt.Fprintln(w, "The gatekeepers need the feature gatekeeper/verdicts on all server nodes (magrathea admin feature list).")
		return
	}
	if len(l.GetGatekeepers()) == 0 {
		fmt.Fprintln(w, "No gatekeeper (make one: magrathea admin gatekeeper create -name <name> -group <group>).")
	} else {
		t := newTable(w, "GATEKEEPER", "ID", "STATE", "SCOPE", "MODE", "RESTRICTS", "HELD", "EXPIRES")
		for _, g := range l.GetGatekeepers() {
			st := g.GetSettings()
			t.row(textsafe.Clean(g.GetName()), g.GetId(), admin.GatekeeperState(g),
				st.GetScopeKind()+" "+textsafe.Clean(g.GetScopeName()), st.GetMode(),
				fmt.Sprintf("%d of %d", g.GetCauses(), g.GetScopeDevices()), fmt.Sprint(len(g.GetHeld())),
				time.UnixMilli(st.GetExpiresMs()).Local().Format(time.DateOnly))
		}
		t.flush()
	}
	if len(l.GetExemptions()) > 0 {
		fmt.Fprintln(w, "Exemptions:")
		for _, e := range l.GetExemptions() {
			fmt.Fprintln(w, "  "+admin.ExemptionText(e))
		}
	}
}

// gatekeeperText writes one gatekeeper with all its fields.
func gatekeeperText(w io.Writer, g *apiv1.GatekeeperInfo) {
	st := g.GetSettings()
	at := func(ms int64) string { return time.UnixMilli(ms).Local().Format("2006-01-02 15:04") }
	dur := func(ms int64) string { return shortDuration(time.Duration(ms) * time.Millisecond) }
	fmt.Fprintf(w, "Gatekeeper:  %s (%s)\n", textsafe.Clean(g.GetName()), g.GetId())
	fmt.Fprintf(w, "State:       %s\n", admin.GatekeeperState(g))
	fmt.Fprintf(w, "Scope:       %s %s\n", st.GetScopeKind(), textsafe.Clean(g.GetScopeName()))
	fmt.Fprintf(w, "Mode:        %s", st.GetMode())
	if st.GetMode() == "required" {
		fmt.Fprintf(w, " (an ok is current for %s, then a grace period of %s", dur(st.GetFreshMs()), dur(st.GetGraceMs()))
		if st.GetJoinGraceMs() > 0 {
			fmt.Fprintf(w, "; %s after a join", dur(st.GetJoinGraceMs()))
		}
		fmt.Fprint(w, ")")
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Brake:       one hour: at most max(%d, %d%% of the scope); 72 hours: at most max(%d, %d%% of the "+
		"scope), at most half of the scope\n", st.GetBrakeCount(), st.GetBrakePercent(), st.GetWindowCount(),
		st.GetWindowPercent())
	if g.GetRevokedMs() == 0 {
		fmt.Fprintf(w, "Now:         restricts %d of %d devices; new causes %d of %d in one hour, %d of %d in 72 hours "+
			"(all gatekeepers: %d of %d)\n", g.GetCauses(), g.GetScopeDevices(), g.GetBrakeHour(), g.GetBrakeHourLimit(),
			g.GetBrakeWindow(), g.GetBrakeWindowLimit(), g.GetNetworkWindow(), g.GetNetworkWindowLimit())
	}
	if h := st.GetHelp(); h != "" {
		fmt.Fprintf(w, "Help text:   %s\n", textsafe.Clean(h))
	}
	if st.GetPresence() {
		fmt.Fprintln(w, "Presence:    yes (the gatekeeper reads when the server nodes last saw the devices of its scope)")
	} else {
		fmt.Fprintln(w, "Presence:    no")
	}
	if d := admin.GatekeeperDestinations(g); len(d) > 0 {
		fmt.Fprintln(w, "Destinations for the repair:")
		for _, x := range d {
			fmt.Fprintln(w, "  "+x)
		}
	}
	fmt.Fprintf(w, "Made:        %s by %s\n", at(g.GetCreatedMs()), textsafe.Clean(g.GetCreatedBy()))
	fmt.Fprintf(w, "Expires:     %s\n", at(st.GetExpiresMs()))
	for _, x := range []struct {
		name string
		ms   int64
	}{{"Paused:", g.GetPausedMs()}, {"Braked:", g.GetBrakedMs()}, {"Stopped:", g.GetRequiredStoppedMs()},
		{"Ended:", g.GetRevokedMs()}, {"Last batch:", g.GetLastTimeMs()}} {
		if x.ms > 0 {
			fmt.Fprintf(w, "%-12s %s\n", x.name, at(x.ms))
		}
	}
	fmt.Fprintf(w, "Key ID:      %s\n", g.GetKeyId())
	if len(g.GetHeld()) > 0 {
		fmt.Fprintf(w, "Held (decide: magrathea admin gatekeeper decide -apply|-drop %s):\n", textsafe.Clean(g.GetName()))
		for _, h := range g.GetHeld() {
			fmt.Fprintln(w, "  "+admin.HeldText(h))
		}
	}
}

// gatekeeperHeld is admin gatekeeper held [<name>]: the held causes of one or of all gatekeepers.
func gatekeeperHeld(w io.Writer, l *apiv1.ListGatekeepersResponse, args []string) error {
	list := l.GetGatekeepers()
	if len(args) == 1 {
		g, err := admin.FindGatekeeper(l, args[0])
		if err != nil {
			return err
		}
		list = []*apiv1.GatekeeperInfo{g}
	}
	if j := jsonResult(w); j != nil {
		held := map[string]any{}
		for _, g := range list {
			held[g.GetName()] = protoJSON(g.GetHeld())
		}
		j.set("held", held)
		return nil
	}
	n := 0
	for _, g := range list {
		if len(g.GetHeld()) == 0 {
			continue
		}
		n++
		fmt.Fprintf(w, "%s (%s; decide: magrathea admin gatekeeper decide -apply|-drop %s):\n",
			textsafe.Clean(g.GetName()), admin.GatekeeperState(g), textsafe.Clean(g.GetName()))
		for _, h := range g.GetHeld() {
			fmt.Fprintln(w, "  "+admin.HeldText(h))
		}
	}
	if n == 0 {
		fmt.Fprintln(w, "No held causes.")
	}
	return nil
}

// deviceExempt is admin device exempt [-for 24h] -reason <text> <name> and admin device unexempt <name>.
func deviceExempt(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			d      *time.Duration
			reason *string
		)
		if verb == "exempt" {
			d = durationFlag(fs, "for", admin.DefaultExemption, "the exemption ends after this time (at most 7d)")
			reason = fs.String("reason", "", "the reason (plain text of one line, at most 200 characters; necessary)")
		}
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			var (
				op  *raftv1.ExemptDevice
				err error
			)
			if verb == "exempt" {
				op, err = st.c.ExemptDeviceOp(st.ctx, fs.Arg(0), *d, *reason)
			} else {
				op, err = st.c.UnexemptDeviceOp(st.ctx, fs.Arg(0))
			}
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

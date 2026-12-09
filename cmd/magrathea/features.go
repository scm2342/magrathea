//go:build !magrathea_agent

package main

import (
	"flag"
	"fmt"
	"github.com/scm2342/magrathea/internal/admin"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// adminFeatures is admin features list: the node gate and the device features (plans/23, question 174).
func adminFeatures(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			r, err := st.c.Features(st.ctx)
			if err != nil {
				return err
			}
			featuresText(x, r, time.Now())
			return nil
		}
	}
}

// featuresText prints the features for a person.
func featuresText(x cmdIO, r *apiv1.ListFeaturesResponse, now time.Time) {
	out := x.stdout
	fmt.Fprintln(out, "Versions: "+admin.VersionsText("server nodes", r.GetNodeVersions())+"; "+
		admin.VersionsText("agents", r.GetAgentVersions()))
	var enabled, waiting []string
	for _, f := range r.GetNodeFeatures() {
		if f.GetEnabled() {
			enabled = append(enabled, f.GetName())
		} else {
			waiting = append(waiting, fmt.Sprintf("%s (lacking: %s)", f.GetName(), strings.Join(f.GetLackingNodes(), ", ")))
		}
	}
	// The ratchet (plans/23): an enabled feature stays enabled, also when an older node joins later.
	fmt.Fprintf(out, "Node features: %d after the base of release 0.15.0, %d enabled (they stay enabled)\n",
		len(r.GetNodeFeatures()), len(enabled))
	for _, e := range enabled {
		fmt.Fprintln(out, "  enabled  "+e)
	}
	for _, w := range waiting {
		fmt.Fprintln(out, "  waits    "+w)
	}
	grace := time.Duration(r.GetGraceMs()) * time.Millisecond
	step := "none yet"
	if r.GetStepMs() > 0 {
		step = time.UnixMilli(r.GetStepMs()).Local().Format(time.DateTime)
	}
	fmt.Fprintf(out, "Device features: quota %d %% of %d active devices, grace period %s, last step %s\n",
		r.GetQuotaPercent(), r.GetActiveDevices(), grace, step)
	if len(r.GetDeviceFeatures()) == 0 {
		fmt.Fprintln(out, "  none in this release")
	}
	for _, f := range r.GetDeviceFeatures() {
		line := fmt.Sprintf("  %-24s %s", f.GetName(), f.GetPhase())
		switch f.GetPhase() {
		case "notice":
			d := time.UnixMilli(f.GetDeadlineMs())
			line += fmt.Sprintf(" until %s (%s)", d.Local().Format(time.DateTime), d.Sub(now).Round(time.Minute))
		case "enabled":
			line += " since " + time.UnixMilli(f.GetEnabledMs()).Local().Format(time.DateTime)
		}
		if f.GetHeld() {
			line += ", held"
		}
		line += fmt.Sprintf("; %d of %d devices have it", f.GetDevicesWith(), r.GetActiveDevices())
		fmt.Fprintln(out, line)
		if l := f.GetLackingDevices(); len(l) > 0 {
			fmt.Fprintf(out, "    lacking: %s\n", strings.Join(l, ", "))
		}
	}
}

// adminFeaturesSettings is admin features settings [-quota N] [-grace D].
func adminFeaturesSettings(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		quota := fs.String("quota", "", "the `percent` of the active devices that a device feature needs for the notice (50 to 100)")
		grace := durationFlag(fs, "grace", 0, "the time from the notice to the enable (at least 24h)")
		return func() error {
			if fs.NArg() != 0 || (*quota == "" && *grace == 0) {
				return errUsage
			}
			cur, err := st.c.Features(st.ctx)
			if err != nil {
				return err
			}
			q, g := int(cur.GetQuotaPercent()), time.Duration(cur.GetGraceMs())*time.Millisecond
			if *quota != "" {
				if q, err = strconv.Atoi(strings.TrimSuffix(*quota, "%")); err != nil {
					return errUsage
				}
			}
			if *grace != 0 {
				g = *grace
			}
			return appliedTo(x.stdout)(st.c.SetDeviceFeatureSettings(st.ctx, q, g))
		}
	}
}

// adminFeaturesHold is admin features hold <feature> on|off.
func adminFeaturesHold(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			args := fs.Args()
			if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.HoldDeviceFeature(st.ctx, args[0], args[1] == "on"))
		}
	}
}

// adminFeaturesEnable is admin features enable <feature>.
func adminFeaturesEnable(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.EnableDeviceFeature(st.ctx, fs.Arg(0)))
		}
	}
}

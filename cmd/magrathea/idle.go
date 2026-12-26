//go:build !magrathea_agent

package main

// The idle limit and the confirmation limit of devices (release 0.28, plan 35, ADR-0059): admin device
// idle-defaults, admin user|group|profile|device idle (the group layer: plan 68 §4.1), admin device confirm-idle.

import (
	"flag"
	"fmt"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func parseLimit(s string, inherit bool) (int64, error) { return admin.ParseLimit(s, inherit) }

func limitText(ms int64) string { return admin.LimitText(ms) }

// adminIdleDefaults is admin device idle-defaults: the network defaults (no flag: show them).
func adminIdleDefaults(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		idleUser := fs.String("user-devices", "", "the idle limit of the user devices (for example 30d, or off)")
		idleService := fs.String("service-devices", "", "the idle limit of the service devices")
		confirmUser := fs.String("confirm-user-devices", "", "the confirmation limit of the user devices (for example "+
			"180d, or 8h: the users log in again after 8 hours)")
		confirmService := fs.String("confirm-service-devices", "", "the confirmation limit of the service devices")
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			cur, err := st.c.Nodes(st.ctx)
			if err != nil {
				return err
			}
			op := &raftv1.SetNetworkIdle{IdleUserMs: cur.GetIdleUserMs(), IdleServiceMs: cur.GetIdleServiceMs(),
				ConfirmUserMs: cur.GetConfirmUserMs(), ConfirmServiceMs: cur.GetConfirmServiceMs()}
			if *idleUser == "" && *idleService == "" && *confirmUser == "" && *confirmService == "" {
				started := "started"
				if !cur.GetIdleStarted() {
					started = "not started yet (the server nodes need release 0.28)"
				}
				fmt.Fprintf(x.stdout, "user devices: idle %s, confirmation %s; service devices: idle %s, confirmation %s; %s\n",
					limitText(op.IdleUserMs), limitText(op.ConfirmUserMs), limitText(op.IdleServiceMs),
					limitText(op.ConfirmServiceMs), started)
				return nil
			}
			for _, f := range []struct {
				v   string
				dst *int64
			}{{*idleUser, &op.IdleUserMs}, {*idleService, &op.IdleServiceMs}, {*confirmUser, &op.ConfirmUserMs},
				{*confirmService, &op.ConfirmServiceMs}} {
				if f.v == "" {
					continue
				}
				if *f.dst, err = parseLimit(f.v, false); err != nil {
					return err
				}
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// adminIdleLimit is admin user|group|profile|device idle <name>: the limits of the layer (no flag: show them).
func adminIdleLimit(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		idle := fs.String("idle", "", "the idle limit: a duration (for example 60d), off, or inherit")
		confirm := fs.String("confirm", "", "the confirmation limit: a duration (for example 365d, or 8h for a user "+
			"device: the user logs in again after 8 hours), off, or inherit")
		return func() error {
			if fs.NArg() < 1 {
				return errUsage
			}
			name := fs.Arg(0)
			if fs.NArg() > 1 { // the flags after the name (as the usage shows them)
				if err := fs.Parse(fs.Args()[1:]); err != nil || fs.NArg() != 0 {
					return errUsage
				}
			}
			op := &raftv1.SetIdleLimit{}
			show := ""
			switch noun {
			case "user":
				users, err := st.c.Users(st.ctx)
				if err != nil {
					return err
				}
				for _, u := range users {
					if u.GetLogin() == name {
						op.SubjectId, op.IdleMs, op.ConfirmMs = u.GetId(), u.GetIdleMs(), u.GetConfirmMs()
						if t := admin.EffectiveLimitsText(u); t != "" { // plan 68 §5 (USE-14)
							show = "; effective: " + t
						}
					}
				}
				if op.SubjectId == "" {
					return fmt.Errorf("no user %q", name)
				}
			case "group": // plan 68 §4.1: the group layer of the user devices of its users
				groups, err := st.c.Groups(st.ctx)
				if err != nil {
					return err
				}
				for _, g := range groups {
					if g.GetName() == name {
						op.SubjectId, op.IdleMs, op.ConfirmMs = g.GetId(), g.GetIdleMs(), g.GetConfirmMs()
					}
				}
				if op.SubjectId == "" {
					return fmt.Errorf("no group %q", name)
				}
			case "profile":
				p, err := st.c.Profile(st.ctx, name)
				if err != nil {
					return err
				}
				op.SubjectId, op.IdleMs, op.ConfirmMs = p.GetId(), p.GetIdleMs(), p.GetConfirmMs()
			default:
				d, err := st.c.Device(st.ctx, name)
				if err != nil {
					return err
				}
				op.SubjectId, op.IdleMs, op.ConfirmMs = d.GetId(), d.GetOwnIdleMs(), d.GetOwnConfirmMs()
				show = fmt.Sprintf("; effective: idle %s (%s), confirmation %s (%s)", limitText(d.GetIdleLimitMs()),
					d.GetIdleLayer(), limitText(d.GetConfirmLimitMs()), d.GetConfirmLayer())
			}
			if *idle == "" && *confirm == "" {
				fmt.Fprintf(x.stdout, "%s %s: idle %s, confirmation %s%s\n", noun, name, limitText(op.IdleMs),
					limitText(op.ConfirmMs), show)
				return nil
			}
			var err error
			if *idle != "" {
				if op.IdleMs, err = parseLimit(*idle, true); err != nil {
					return err
				}
			}
			if *confirm != "" {
				if op.ConfirmMs, err = parseLimit(*confirm, true); err != nil {
					return err
				}
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// adminConfirmIdle is admin device confirm-idle <name>: an admin confirms a service device (medium).
func adminConfirmIdle(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			d, err := st.c.Device(st.ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.ConfirmDevice{DeviceId: d.GetId()})))
		}
	}
}

// idleText is the mark of the limits in admin device list.
func idleText(d *apiv1.Device, now time.Time) string {
	if t := admin.IdleText(d, now); t != "" {
		return "  (" + t + ")"
	}
	return ""
}

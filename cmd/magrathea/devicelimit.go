//go:build !magrathea_agent

package main

// The limit of the devices of a user (release 0.57, plan 70 §10a): admin device limit (the network default
// devices.max_per_user) and admin user device-limit (the own value of a user).

import (
	"flag"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// adminDeviceLimit is admin device limit [<number>|off]: the network default (no value: show it).
func adminDeviceLimit(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			switch fs.NArg() {
			case 0:
				cur, err := st.c.Nodes(st.ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(x.stdout, "devices of each user (devices.max_per_user): %s\n", admin.DeviceLimitText(cur.GetDeviceLimit()))
				return nil
			case 1:
				n, err := admin.ParseDeviceLimit(fs.Arg(0), false)
				if err != nil {
					return err
				}
				return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetDeviceLimit{Max: n})))
			}
			return errUsage
		}
	}
}

// adminUserDeviceLimit is admin user device-limit <login> [<number>|off|inherit]: the own value of a user (no value:
// show it with the number of the devices).
func adminUserDeviceLimit(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 && fs.NArg() != 2 {
				return errUsage
			}
			users, err := st.c.Users(st.ctx)
			if err != nil {
				return err
			}
			for _, u := range users {
				if u.GetLogin() != fs.Arg(0) {
					continue
				}
				if fs.NArg() == 1 {
					fmt.Fprintf(x.stdout, "user %s: device limit %s; devices: %s\n", u.GetLogin(),
						admin.DeviceLimitText(u.GetOwnDeviceLimit()), admin.UserDevicesText(u))
					return nil
				}
				n, err := admin.ParseDeviceLimit(fs.Arg(1), true)
				if err != nil {
					return err
				}
				return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetDeviceLimit{UserId: u.GetId(), Max: n})))
			}
			return fmt.Errorf("no user %q", fs.Arg(0))
		}
	}
}

package agent

import (
	"net"
	"os/user"

	"github.com/scm2342/magrathea/internal/winpipe"
	"golang.org/x/sys/windows"
)

// superUserID is the user whose join records no user who joined: SYSTEM (as root). An administrator with an elevated
// token is recorded: that token has the SID of the user, and the same user without elevation uses the device later.
const superUserID = winpipe.SIDSystem

// joinedUserRule: Windows has no polkit and no groups of the socket; the agent gives the user who joined the actions
// of joinedUserActions itself (plan 52 §4).
const joinedUserRule = true

// ownUser is the user of the agent process (the virtual account of the service).
func ownUser() localUser {
	sid, admin, err := winpipe.TokenUser(windows.GetCurrentProcessToken())
	if err != nil {
		return localUser{id: "unknown"}
	}
	return localUser{id: sid, admin: admin}
}

// lookupUser is the local user of an account: its SID. Whether it is an administrator is a property of a token, not of
// an account: false.
func lookupUser(u *user.User) (localUser, error) { return localUser{id: u.Uid}, nil }

// inGroup: Windows has no groups of the socket (plan 52 §4).
func inGroup(localUser, string) bool { return false }

// connKey: at the accept the agent does not know the user of a pipe client yet (the impersonation needs data). Only
// the total limit applies; the DACL of the pipe permits only the administrators and the user who joined.
func connKey(net.Conn, func(uint32) uint32) (key string, unlimited bool) { return "", false }

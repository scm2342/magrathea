//go:build !windows

package agent

import (
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
)

// superUserID is the user whose join records no user who joined (root: it has all rights).
const superUserID = "0"

// joinedUserRule: Unix has polkit and the groups for the user who joined (no rule of the agent itself).
const joinedUserRule = false

// ownUser is the user of the agent process.
func ownUser() localUser { return unixUser(uint32(os.Getuid())) }

// lookupUser is the local user of an account.
func lookupUser(u *user.User) (localUser, error) {
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return localUser{}, err
	}
	return unixUser(uint32(n)), nil
}

// inGroup reports whether the user is a member of the group name.
func inGroup(u localUser, name string) bool {
	if name == "" {
		return false
	}
	grp, err := user.LookupGroup(name)
	if err != nil {
		return false
	}
	uu, err := user.LookupId(u.id)
	if err != nil {
		return false
	}
	gids, err := uu.GroupIds()
	return err == nil && slices.Contains(gids, grp.Gid)
}

// connKey is the key of a connection for the limit of each user (S-80): the user of its uid (S-164: a subordinate UID
// counts as its user). unlimited: root, or a peer without credentials.
func connKey(c net.Conn, owner func(uint32) uint32) (key string, unlimited bool) {
	_, peer, err := peerCred(c)
	if err != nil || peer == 0 {
		return "", true
	}
	return strconv.FormatUint(uint64(owner(peer)), 10), false
}

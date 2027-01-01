package workloadrun

import (
	"fmt"
	"os/user"
	"strconv"
)

// User is the user of the handlers (plan 78 §4.9): the user ID, the group ID and the supplementary groups.
type User struct {
	UID, GID uint32
	Groups   []uint32
}

// LookupUser returns the user of the handlers from its name or its user ID (os/user: /etc/passwd and /etc/group).
func LookupUser(name string) (User, error) {
	u, err := user.Lookup(name)
	if err != nil {
		if _, nerr := strconv.ParseUint(name, 10, 32); nerr == nil {
			u, err = user.LookupId(name)
		}
		if err != nil {
			return User{}, err
		}
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return User{}, fmt.Errorf("the user ID of %s: %w", name, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return User{}, fmt.Errorf("the group ID of %s: %w", name, err)
	}
	out := User{UID: uint32(uid), GID: uint32(gid), Groups: []uint32{uint32(gid)}}
	ids, err := u.GroupIds()
	if err != nil {
		return User{}, fmt.Errorf("the groups of %s: %w", name, err)
	}
	for _, g := range ids {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil || uint32(n) == out.GID {
			continue
		}
		out.Groups = append(out.Groups, uint32(n))
	}
	return out, nil
}

package admin

import (
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// NewUser is the operation that makes a user. The state machine needs a display name: an empty name is the login.
func NewUser(id, login, name string, roles []string) *raftv1.CreateUser {
	name = strings.TrimSpace(name)
	if name == "" {
		name = login
	}
	return &raftv1.CreateUser{Id: id, Login: login, DisplayName: name, Roles: roles}
}

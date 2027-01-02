package agent

import "strconv"

// localUser is a user of the host at the agent socket (plan 52 step c): a uid on Unix, a SID on Windows.
type localUser struct {
	id    string // the uid as a decimal number (Unix) or the SID (Windows)
	uid   uint32 // Unix: the uid for polkit and the groups; Windows: 0
	admin bool   // root; Windows: SYSTEM, or a member of Administrators with an elevated token (question 416)
}

// unixUser is the local user of a uid.
func unixUser(uid uint32) localUser {
	return localUser{id: strconv.FormatUint(uint64(uid), 10), uid: uid, admin: uid == 0}
}

// privileged reports whether u is root (an administrator on Windows) or the user of the agent: they get each call of
// the socket without a check.
func (a *Agent) privileged(u localUser) bool { return u.admin || u.id == a.own.id }

// joinedBy reports whether u is the user of the socket who joined the host (ADR-0070, P-02).
func (a *Agent) joinedBy(u localUser) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state != nil && a.state.JoinedBy != "" && a.state.JoinedBy == u.id
}

// joinedUserActions are the actions that the user who joined gets from the agent itself where the platform has no
// polkit and no groups (Windows, plan 52 §4): the actions that polkit gives an active user without the password of an
// admin. The settings and the actions for another user need an administrator.
var joinedUserActions = map[string]bool{actionUse: true, actionJoin: true, actionSwitch: true, actionForget: true,
	actionGrant: true, actionProve: true}

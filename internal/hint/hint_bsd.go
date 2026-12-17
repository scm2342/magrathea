//go:build openbsd || freebsd

package hint

// The texts of OpenBSD and FreeBSD: the rc.d service magrathea, and the agent socket for root and the group wheel.
const (
	Elevated     = "root (doas or sudo)"
	StartAgent   = "as root: rcctl start magrathea (OpenBSD) or service magrathea start (FreeBSD)"
	AgentStatus  = "rcctl check magrathea (OpenBSD) or service magrathea status (FreeBSD)"
	AgentUsers   = "are you in the group wheel"
	RestartAgent = "as root: rcctl restart magrathea (OpenBSD) or service magrathea restart (FreeBSD)"
	RefusedNext  = "ask the admin of this computer"
)

// AsAdmin is the command with the rights of root.
func AsAdmin(cmd string) string { return cmd + " as root" }

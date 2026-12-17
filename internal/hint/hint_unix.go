//go:build !windows && !darwin && !openbsd && !freebsd

package hint

// The texts of Linux (systemd) and of the other systems.
const (
	Elevated     = "root (sudo)"
	StartAgent   = "Linux with systemd: sudo systemctl start magrathea-agent"
	AgentStatus  = "systemctl status magrathea-agent"
	AgentUsers   = "are you in its group (magrathea-users)"
	RestartAgent = "sudo systemctl restart magrathea-agent"
	RefusedNext  = "ask the admin of this computer"
)

// AsAdmin is the command with the rights of root.
func AsAdmin(cmd string) string { return "sudo " + cmd }

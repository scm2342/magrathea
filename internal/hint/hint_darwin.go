package hint

// The texts of macOS: `magrathea install` copies the binary of root, so the install is also the update and the
// restart of the agent (plan 51 §2).
const (
	Elevated     = "root (sudo)"
	StartAgent   = "Linux with systemd: sudo systemctl start magrathea-agent"
	AgentStatus  = "systemctl status magrathea-agent"
	AgentUsers   = "are you in its group (magrathea-users)"
	RestartAgent = "sudo magrathea install"
	RefusedNext  = "ask the admin of this computer"
)

// AsAdmin is the command with the rights of root.
func AsAdmin(cmd string) string { return "sudo " + cmd }

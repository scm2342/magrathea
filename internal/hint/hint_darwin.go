package hint

// The texts of macOS: `magrathea install` copies the binary of root, so the install is also the update and the
// restart of the agent (plan 51 §2).
const (
	Elevated     = "root (sudo)"
	StartAgent   = "sudo launchctl kickstart system/org.magrathea.service"
	AgentStatus  = "sudo launchctl print system/org.magrathea.service"
	AgentUsers   = "are you an administrator of the Mac (the group admin)"
	RestartAgent = "sudo magrathea install"
	RefusedNext  = "ask the admin of this computer"
)

// AsAdmin is the command with the rights of root.
func AsAdmin(cmd string) string { return "sudo " + cmd }

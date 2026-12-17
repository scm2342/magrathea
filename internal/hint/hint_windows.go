package hint

// The texts of Windows (plan 52 step k): an elevated terminal instead of sudo, the services of the SCM instead of
// systemd.
const (
	Elevated     = "an administrator in a terminal as administrator"
	StartAgent   = "Start-Service MagratheaAgent in a PowerShell as administrator"
	AgentStatus  = "Get-Service MagratheaAgent"
	AgentUsers   = "are you the user who joined, or an administrator"
	RestartAgent = "Restart-Service MagratheaAgent in a PowerShell as administrator"
	// Before the join only an administrator with an elevated token may use the agent (plan 52 §4).
	RefusedNext = "only the user who joined and an administrator may use it; to join, run magrathea join in a " +
		"terminal as administrator"
)

// AsAdmin is the command in a terminal as administrator.
func AsAdmin(cmd string) string { return cmd + " in a terminal as administrator" }

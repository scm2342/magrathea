//go:build !darwin

package devclient

// restartAgent is the command that restarts the agent of the systemd units.
const restartAgent = "sudo systemctl restart magrathea-agent"

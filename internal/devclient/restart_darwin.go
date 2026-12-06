//go:build darwin

package devclient

// restartAgent is the command that restarts the agent of macOS: `magrathea install` copies the binary of root, so
// the install is also the update (plan 51 §2).
const restartAgent = "sudo magrathea install"

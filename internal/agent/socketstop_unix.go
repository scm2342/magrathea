//go:build !windows

package agent

// socketFailureStops: on Unix a failure of the agent socket is logged, and the agent runs on without it (S-384).
const socketFailureStops = false

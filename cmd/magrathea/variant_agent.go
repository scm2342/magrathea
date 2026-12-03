//go:build magrathea_agent

package main

// The minimal build magrathea-agent (release 0.33, plan 41 §2.5, ADR-0067, ADR-0070 P-14): the agent, Nebula, the
// join and the local commands of the device; no server, edge, admin commands, TUI, web GUI, tray or MCP.

// Variant is the name of the build: "full" or "agent".
const Variant = "agent"

// variantText follows the version in `magrathea version`.
const variantText = " (the minimal build magrathea-agent)"

// versionSuffix follows the version that the agent reports (the device list shows it, P-14).
const versionSuffix = "+minimal"

// fullCommands are the commands of the full build only: none here.
func fullCommands() []*command { return nil }

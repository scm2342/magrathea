//go:build !magrathea_agent

package main

// The full build (the default): all commands. The build tag magrathea_agent makes the minimal build magrathea-agent
// (release 0.33, plan 41 §2.5, ADR-0067, ADR-0070 P-14); build tags only in this directory.

// Variant is the name of the build: "full" or "agent".
const Variant = "full"

// variantText follows the version in `magrathea version`.
const variantText = ""

// versionSuffix follows the version that the agent reports (the device list shows it).
const versionSuffix = ""

// fullCommands are the commands of the full build only.
func fullCommands() []*command {
	return []*command{
		serverCommand(),
		leaf("signer", nodeOnly(serverNodeUnsupported, "signer", signerMain)),
		{name: "edge", setup: edgeMain, values: logValues},
		k8sCommand(), // release 0.47 (plan 56)
		adminCommand(),
		{name: "tui", setup: tuiMain, usage: tuiUsage},
		{name: "gui", setup: guiMain, usage: guiUsage},
		{name: "mcp", setup: mcpMain, values: map[string][]string{"show": {"names", "email"}}, usage: mcpUsage},
		monitorCommand(),
		changeCommand(),
		configCommand(),     // release 0.40 (plan 43)
		gatekeeperCommand(), // release 0.60 (plan 79)
		trayCommand(),
		nmPluginCommand(), // release 0.36 (ADR-0072)
		debugCommand(),
		consentCommand(),   // release 0.35 (plan 47)
		reportsCommand(),   // release 0.53 (plan 65 §3)
		wireguardCommand(), // release 0.50 (plan 58)
		backupCommand(),    // release 0.37 (plan 44 §3.7)
		authCommand("login"),
		authCommand("logout"),
		authCommand("whoami"),
		authCommand("credential", "setup", "password", "totp", "recovery"),
		rootCommand(),
		{name: "docs", setup: docsMain, usage: docsHelp},
		completionCommand(),
		{name: "__complete", hidden: true, raw: true, setup: completeMain},
	}
}

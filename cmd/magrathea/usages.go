package main

// The usage texts of the commands for a person (CLI-03, plan 67 B20): the usage line, then what the command does.

const joinUsageLine = "usage: magrathea join [-name <device>] [-yes | -fingerprint <hex>] [-idp <name>] [-device] " +
	"[-web] [-no-browser]\n" +
	"                      [-request [-claim-name <text>] [-claim-email <text>]]\n" +
	"                      [<join file | MGJ1 text | join link | domain[/network]>]\n"

const joinUsage = joinUsageLine + `
Join this device to a network. The argument is a join file, the MGJ1 text of a token, a join link, or the domain of
an organization (with a network name after a slash). Without an argument, the command reads the join text from stdin.
The command shows the network and its fingerprint and asks before it joins; -yes or -fingerprint confirms it for
automation. Without a token, -idp logs in at an identity provider, and -request sends an access request to your admin.
With systemd, use sudo magrathea-join; without systemd, use magrathea up.
The help does not show the flags of the wrappers and the services.
`

const upUsage = `usage: sudo magrathea up [flags] [<join file | MGJ1 text>]

Run this device without systemd: join the network if necessary (as magrathea join), then run Nebula and the agent in
the foreground until Ctrl-C or magrathea down.
`

const downUsage = `usage: sudo magrathea down [-purge [-yes]]

Stop magrathea up. -purge then deletes the keys and the certificates of this device.
`

const statusUsage = `usage: magrathea status [-peers]

Show the state of this device: the network, the certificates, the connection to the server nodes, the exit node and
the notices. -peers also shows the tunnels to the other hosts.
`

const connectUsage = `usage: magrathea connect

Connect this device to the network again after magrathea disconnect.
`

const disconnectUsage = `usage: magrathea disconnect

Stop Nebula of this device until magrathea connect: no tunnels, no names of the network, no exit node. A kill switch
stays on. The network can forbid it.
`

const forgetUsage = `usage: magrathea forget [-network <name>] [-local]

Leave the network: the device revokes its own certificate, then the agent deletes the state of the network. The
command asks for the name of the network as the confirmation.
`

const installUsage = `usage: sudo magrathea install [flags]

Install the services of Magrathea on this host (on Windows: in a terminal as administrator). Then join the device.
`

const uninstallUsage = `usage: sudo magrathea uninstall [flags]

Remove the installation of magrathea install. -purge also deletes the state of this host.
`

const loginUsage = `usage: magrathea login [-user <login>] [-recovery | -webauthn | -idp <name> [-device | -web]] [-step-up]

Log in as an admin or a user on this device: with the password and the TOTP code, a recovery code, a passkey, or an
identity provider. -step-up renews the step-up of the current session.
`

const logoutUsage = `usage: magrathea logout

End the session of this user on this device.
`

const whoamiUsage = `usage: magrathea whoami

Show the user of the session on this device and its roles.
`

const guiUsage = `usage: magrathea gui [-no-browser] [-idle-stop <duration>]

Start the local web GUI of this device (only on localhost) and open it in the browser: this device and, after the
login, all admin pages.
`

const tuiUsage = `usage: magrathea tui [-interval <duration>]

Start the terminal frontend: this device and the daily administration. ? shows the keys.
`

const mcpUsage = `usage: magrathea mcp [-local] [-show names,email]

Start the MCP server for an AI tool through stdio. Changes are proposals that a person approves. -local gives only the
tools of this device, without a login.
`

# 54 – Host integration: the firewall mode of a host and local hooks (release 0.41)

Status: implemented on `main` for release 0.41 on Linux (§11), with the fixes of SR-2026-12-10 (S-245 to S-250,
S-258, S-259); questions 437 to 441 decided, 442 open. IDEA-0043 and IDEA-0044.
Related: S-243 (plan 30).

## 1. Facts of the current code

- Linux, a gateway or an exit node: the keeper in `magrathea nebula` (`internal/gateway`) writes the nftables table
  `inet magrathea` in one transaction: the chain `forward` (replies; from the overlay only to the networks of the
  routes, or for an exit node to the public addresses; no new connections from the site, ADR-0027), the chain
  `input` (from the overlay only the overlay addresses of the host and the networks of its routes, F27), the chain
  `postrouting` (NAT), and the chain `output` of the kill switch. All base chains have the policy `accept`. The
  keeper writes the table again when another program removes it.
- The keeper turns on `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` when a route or the exit needs
  them. When they were off, it keeps a marker (the chains `forwarding_v4`, `forwarding_v6`) and turns them off
  again when the routes are gone.
- nftables runs each base chain of a hook. A `drop` in one table wins over an `accept` in another table.
- The processes: the agent runs as the user `magrathea` (no root, no network capabilities); `magrathea nebula`
  runs as `magrathea-nebula` with the network capabilities (the units in `contrib/systemd/`). The agent socket has
  `WatchStatus`.

## 2. The problems

1. A forward chain of the host admin with the policy `drop` stops the traffic of the gateway or the exit node.
   Nothing tells the admin why (the status shows a connected exit node; the traffic does not pass).
2. S-243: the forwarding is for all interfaces. When Magrathea turned it on, the host also forwards between its other
   interfaces (its chain `forward` only decides the traffic of the overlay interface).
3. The host admin can not put the rules of Magrathea into an own ruleset: the keeper always writes its table.
4. The host admin can not run local programs at the events of the overlay (connected, disconnected, a new exit
   node) without a watch of their own.

## 3. The firewall mode (IDEA-0043)

The host admin selects the mode with a flag of `magrathea nebula` (`-firewall <mode>`; in NixOS an option of the
module; in the packages a drop-in file of the unit). Only root changes it. The network can not change it.

| Mode | The table `inet magrathea` | The host admin |
|------|-----------------------------|----------------|
| `managed` (default) | all rules, as now | nothing |
| `protect` | only the rules that protect (the drops of `forward` and `input`, the kill switch); no accept, no NAT | the accept of the traffic, the NAT and the forwarding (sysctl) |
| `off` | no table | all, also the protections (the site block, the input limit, the kill switch) |

- `magrathea gateway rules` shows the rules of the mode `managed` for the current routes: the host admin can copy
  the accept and the NAT rules into the own ruleset.
- In `protect`, the keeper does not change the forwarding; the status warns when the routes need it and it is off.
- `off` (question 438): ADR-0002, a conflict of security and control: the default stays `managed`, and `off` is the
  less secure option that the host admin selects. The keeper writes no table and does not change the forwarding;
  `magrathea gateway rules` shows all rules, also the protections. The frontends show `off` as a warning.
- The agent reports the mode; the frontends show it on the device when it is not `managed` (question 439).

## 4. The diagnosis (both modes)

The keeper reads the ruleset (`nft -j list ruleset`) at each step and finds the base chains of other tables on the
hook `forward` with the policy `drop`, or with a rule that drops all (as built; the hooks `input` and `postrouting`
are not read yet). When such a
chain exists and the routes or the exit node need the hook, the status of the device has a warning with only
the hook and the kind: "another firewall of the host drops on the hook forward: it can stop the exit traffic". No
names of tables or chains, no rules, no addresses go to the network (question 440: the ruleset of a host can be
sensitive). The details are only on the host: in the log of `magrathea nebula`, and with a local command as root
(`magrathea gateway check`). The frontends show the warning of the device.

## 5. S-243: the forwarding of the other interfaces

When the keeper turned the forwarding on (the marker), the chain `forward` ends with a drop of all other forwarded
traffic of that IP version. Risk: Docker, libvirt or LXD that start later forward between their bridges and the
network card; their accept rules do not help, because the drop of Magrathea wins (section 1). Thus a flag of
`magrathea nebula` (`-forward-other`, the old behavior) and a warning in the status when the counter of that
drop increases. Question 437.

## 6. Local hooks (IDEA-0044)

- A separate small service `magrathea hooks` (unit `magrathea-hooks.service`, root; off by default) watches the
  agent (`WatchStatus`) and runs the files of `/etc/magrathea/hooks.d/` at each event, in the order of the names.
  The agent stays without privileges, and only an admin who turns the unit on gets hooks that run as root.
- The input: the name of the event in `argv[1]`, the event as JSON on stdin (`version`, `event`, `time`, the
  device, the interface, the overlay addresses, the exit node), an environment with only `PATH` and
  `MAGRATHEA_HOOK_VERSION`.
- The checks: root owns each file and each parent directory, and the group and the others can not write them; else
  the service does not run the file and logs the reason. A timeout (30 s), no wait of the agent.
- The events: `start`, `connected`, `disconnected`, `addresses-changed`, `routes-changed`, `exit-changed`. Later
  events only with a new version of the JSON. Question 441.
- As built, with the fixes of SR-2026-12-10: the checks go up the real path of a linked directory (S-245); the
  service checks the values of the agent before a hook runs (names as DNS labels, addresses, at most 1 MiB of
  `routing.json`, no link at its name, no FIFO; S-247), logs a file with another name once (S-250), and the event
  has `exit.firewall_mode` (S-248). `magrathea gateway rules` writes the table `inet magrathea_host`, because the
  keeper owns `inet magrathea` in each mode (S-246).
- The network can not start, name, change or send a hook.

## 7. Not in 0.41

The reported hash of local files (IDEA-0042); an expected hash for a group; hooks on macOS (the same service with
launchd: after Linux).

## 8. Tests

- Unit tests of `internal/gateway`: the script of `protect` (no accept, no NAT, all drops), the drop of S-243 only
  with the marker, the parser of the ruleset (base chains of other tables with the policy drop).
- VM tests: `gateway-exit` with a host firewall that drops the forwarding (the status has only the code; the log
  and `gateway check` name the chain), a second LAN interface (S-243: no forwarding between the LANs), and the hooks
  (the events, the JSON, a file that the group can write: not run). As built, no VM test runs `protect` or `off`
  with the rules of a host admin (E-05 of SR-2026-12-10: the unit tests cover the scripts).

## 9. The release

A security round (`.claude/skills/security-round`) after all changes of 0.41, before the tag (the owner,
2026-12-10). It reviews also the new attack surface of this plan: the hook service as root, the checks of the
owners and the modes of the hook files, the parser of the ruleset, and the mode `off`.

## 10. Hosts that are not Linux (question 442; plan 57)

The proposal of the owner: on FreeBSD, OpenBSD and macOS the mode is always `off`, and the host admin uses the
hooks. Then the events of the hooks need more data: the overlay interface and networks, the networks of the routes,
NAT or routed, the exit node, and an event `routes-changed`. The hook service needs an rc.d script.
Decided (question 442, 2026-12-13): the proposal is the rule for all hosts that are not Linux. Plan 57 applies it to
OpenBSD and FreeBSD.

## 11. The implementation (0.41, Linux)

- `magrathea nebula -firewall managed|protect|off` (`gateway.ParseMode`; NixOS `services.magrathea.firewall.mode`);
  `-forward-other` (S-243; NixOS `services.magrathea.firewall.forwardOther`).
- The keeper writes `firewall.json` (mode, warnings as codes, time) into `RUNTIME_DIRECTORY` of its unit (0640, the
  group magrathea). The agent reads it next to the control socket of Nebula (at most 2 minutes old) and reports it in
  the posture (`Posture.host_firewall`) when the mode is not `managed` or there is a warning; a change makes the next
  step of the loop send the report. The server node gives only the known mode and codes to the device view
  (`Device.host_firewall`, `gateway.Known`). The frontends use `admin.HostFirewallText`.
- The codes: `other-drop-forward`, `other-forwarding-dropped`, `forwarding-off`.
- A server node as a gateway does not report its status (no posture); its log has the warnings.
- The hooks: `internal/hooks` and `magrathea hooks` (also in the minimal build); the unit `magrathea-hooks.service`
  (installed, not enabled), NixOS `services.magrathea.hooks.enable` and `.path`. The events `start`, `connected`,
  `disconnected`, `addresses-changed`, `routes-changed`, `exit-changed`; the JSON has the data of question 442 (the
  interface, the overlay networks, the routes with NAT or routed, the exit node). The service reads `routing.json` of
  the agent (the routes are not in the status); the long-poll of 30 s is the longest delay of `routes-changed`. The
  checks: the names of run-parts, a regular file of root, no write of the group or the others for the file and each
  directory above it. `magrathea hooks -print` and `-run <event>`.
- `magrathea gateway rules [-mode managed|protect]` (§3; `off` shows all rules) and `magrathea gateway check` (§4:
  the mode, the warnings and the names of the chains, on the host only).
- Not done yet: an rc.d script and macOS (question 442).

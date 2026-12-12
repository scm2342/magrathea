# 21 – Overlay DNS (release 0.4)

The design of Phase 2, release 0.4 (questions 79 and 82): the overlay DNS in the mode `split`, on Linux with
systemd-resolved. The rules come from 10 (zone, names, modes, security); this document gives the scope and the
technical defaults.

## Scope

| In 0.4 | Later |
|--------|-------|
| The stub resolver of the agent with a local cache of the zone (question 88) | the DNS of the server nodes, DNS hosts; the mode `full` and the search domains came in release 0.8 (24) |
| Automatic names: `<device>.<login>.<zone>` (user devices), `<device>.<zone>` (devices of profiles), `<node>.<zone>` (server nodes); A and AAAA | SRV, TXT, more zones, reserved names, the primary device of a user |
| Admin records A, AAAA, CNAME; they have priority over the automatic names (question 89) | |
| The filtered zone view (question 43) | the full zone view as a setting |
| Linux with systemd-resolved (question 82) | `resolv.conf`, macOS, Windows, FreeBSD, Android (10) |

## Path of a query

1. An application asks systemd-resolved for `db.alice.home.internal`.
2. resolved sends the query to the DNS server of the link `mg0`, because `mg0` has the routing domain
   `~home.internal`. That server is the overlay address of this device, port 53.
3. The stub resolver of the agent answers from its cache of the zone (authoritative; NXDOMAIN for an unknown name
   in the zone; REFUSED for a name outside the zone). It does not need a server node: the names resolve also when
   no node is reachable (08).

## Who does what

- **Server node:** makes the zone view of each host from the replicated state and sends it with the configuration
  (`WatchConfig`). Each change of the names or of the policy that changes a view is a new configuration of the
  host.
- **Agent:** writes the view into the generation (`dns.json`, next to `nebula.yml`), and serves it on its overlay
  addresses, port 53, UDP and TCP (question 87). The agent gets only the capability `CAP_NET_BIND_SERVICE`
  (ambient in the unit, and for the agent child of `magrathea up`).
- **`magrathea nebula`:** after the interface is up and after each reload, it sets the link DNS of systemd-resolved
  with `resolvectl dns <dev> <addresses>` and `resolvectl domain <dev> ~<zone>` (question 86). resolved permits
  this only for root or with polkit (spike 0.4a, `plans/spikes/resolved.md`): a polkit rule permits the user
  `magrathea-nebula` the actions `org.freedesktop.resolve1.set-dns-servers`, `set-domains` and `revert`, and
  nothing else. `magrathea install` and the NixOS module install the rule; without polkit, DNS is off. In
  `magrathea up`, the root parent process sets the link DNS after each start of its Nebula child. Without
  `dns.json`, or when the device turns DNS off, it runs `resolvectl revert <dev>`. The link DNS goes away with the
  interface (spike R5).
- **`magrathea status` and the TUI:** show the DNS state: on (zone, number of names), or off and why (no
  systemd-resolved, no polkit rule, turned off on the device, `resolvectl` failed) (question 82).

## Zone view (question 43)

The view of a host contains:
- the names of the host itself and of the server nodes;
- the names of each host that this host can reach under the compiled policy: the other host has an inbound rule
  that matches this host (any port and protocol);
- all admin records. A CNAME whose target is in the zone does not add the target to the view.

Thus, a device can not list the devices of the network that it can not reach.

## Admin records (question 89)

- Operations `PutDNSRecord` (`id`, `name`, `type` A|AAAA|CNAME, `value`, `ttl_s`) and `DeleteDNSRecord` (`id`);
  table `dns_records` (state migration 3). Roles: `owner`, `admin`. Risk class: medium (a name can redirect
  traffic of all devices).
- `name` is relative to the zone (`gitlab`, `ci.build`), each label with the rules of a host name. One name has
  either one CNAME or A/AAAA records (no mix). A record with the name of a device or node hides that name;
  `admin dns record list` marks such a record (`hides`).
- CLI: `magrathea admin dns record add -name gitlab -type A -value 10.87.0.30 [-ttl 300]`,
  `admin dns record remove <name> [-type T]`, `admin dns record list`.

## Technical defaults

- DNS library: `github.com/miekg/dns` (already in the module graph through Nebula).
- TTL of automatic names: 60 s; admin records: `ttl_s`, default 300 s. The stub sets the AA bit.
- The device can turn DNS off: `magrathea agent -dns=false` (NixOS option `services.magrathea.agent.dns`); the
  agent then writes `dns.json` with `"mode": "off"`. A setting for each profile comes with the client settings
  (Phase 4).
- The agent binds the stub to its overlay addresses after Nebula made the interface; it tries again after each new
  generation and every 10 s until the bind works.
- A query from another host to the stub goes through Nebula, and the firewall of this host decides (default deny);
  the compiler adds no rule for port 53 in 0.4. The stub answers only a source on loopback or in the overlay networks
  of the certificate (S-265: Linux also delivers a packet for the overlay address that arrives on the local network).

## Steps of 0.4

- 0.4a: spike `spike-resolved` (done, `plans/spikes/resolved.md`): a per-link server on the own overlay address
  works, split DNS operates; resolved needs root or polkit, not `CAP_NET_ADMIN`; the link DNS goes away with the
  interface.
- 0.4b (done): admin records (operations, migration 3, CLI) and the zone view in the configuration
  (`ConfigBundle.dns`, `ZoneView`). Technical defaults: the server node makes the view of each host in the same
  step as its Nebula configuration, so a new view is a new configuration version; `policy.HostConfig.Admits`
  decides "can reach"; nodes are `<node name>.<zone>`; a host that is not active gets only the admin records.
- 0.4c (done): the stub resolver in the agent, `dns.json`, `-dns=false`. Technical defaults: package
  `internal/zone` (the format of `dns.json` with a strict check, because `magrathea nebula` gives its values to
  `resolvectl`; the stub server). The stub answers authoritatively: the records of the type, a CNAME chain in the
  zone view (at most 8; a loop gives SERVFAIL), NODATA, NXDOMAIN, and REFUSED outside the zone. The agent reads
  `dns.json` after each new generation and every 10 s, and binds again until it works. `GetStatus` and
  `magrathea status` show the DNS state. The units of the agent get `CAP_NET_BIND_SERVICE` (ambient, and as the
  only capability in the bounding set); `magrathea up` gives it to the agent child.
- 0.4d (done): `magrathea nebula` sets resolved; DNS state in `magrathea status` and the TUI. Technical defaults:
  package `internal/resolved`. A keeper compares, every 5 s, the zone, the interface, the addresses of `dns.json` and
  the index of the interface with the last success, and runs `resolvectl dns|domain` after a change (a new
  interface after a restart of Nebula loses the link DNS, spike R5), or `resolvectl revert` once in the mode off;
  without `dns.json` (a server node) it does nothing. `magrathea nebula -resolved=false` turns the keeper off; the
  Nebula child of `magrathea up` gets it, and the root parent runs the keeper (root reads `dns.json` of the user
  of `up`, only below the state directory, refer to 18; `zone.Parse` checks it strictly, and `resolvectl` runs
  without a shell; the user can only change the DNS of the own host, as with sudo). The polkit rule is
  `contrib/polkit/50-magrathea.rules`; `magrathea install`
  writes it for a device (`/etc/polkit-1/rules.d`, with `-runtime` `/run/polkit-1/rules.d`), `uninstall` removes
  it, and the NixOS module uses the same file (`security.polkit.extraConfig`). The status runs `resolvectl status
  <dev>` (read only) and says whether resolved has the stub resolver and the domain.
- 0.4e (done): VM test `dns`, documentation (README, slides), release 0.4.0. The VM test found that dhcpcd (through
  resolvconf) removed the link DNS of `mg0`: the keeper now reads the state of resolved in each step and sets it
  again, and the NixOS module tells dhcpcd not to manage the Nebula interface.

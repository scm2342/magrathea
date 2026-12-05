<p align="center"><img src="docs/logo/magrathea.svg" alt="The Magrathea logo: a planet under construction, half built from plates, half a wireframe of network nodes" width="180"></p>

# Magrathea

Magrathea manages [Nebula](https://github.com/slackhq/nebula) overlay networks. It operates the certificate
authority, issues and renews the certificates, compiles one central firewall policy for all hosts, and enrolls new
devices. It runs on your own server hosts, next to the lighthouses. The tunnels continue when Magrathea is not
available: Magrathea is not in the data path.

> **Warning: early days, no guarantees.** Magrathea is young software (the first commit is of 2026-11-22) and has
> no stable release. The formats, the commands and the behavior can change from one release to the next. It can
> have errors that stop your network or make it less secure. Do not use it for networks that your work, your
> income or your safety depends on. The software comes "as is", without warranty of any kind (refer to the
> [licenses](#license)). If you use it, use it for a test network or a home lab, and keep a way to reach your hosts
> without it.

## What it does

- **Certificates without manual work.** A CA on each server node, an optional offline root key, Nebula v2
  certificates. The agents renew the certificates automatically. You set an *outage budget* (for example 24 hours:
  the time that the network operates without any server node), and Magrathea calculates the lifetimes from it.
- **One policy for the network.** `allow from group:web to group:db tcp/5432`. Magrathea compiles the Nebula
  firewall of each host. The default is deny.
- **Enrollment.** Join files, `MGJ1:` text and QR codes with signed descriptors and TLS pins; approval modes and
  verification codes; quarantine for new devices.
- **Signed and reviewed changes.** Each change is a change set, signed by the device of the admin, in a hash chain.
  Before a change applies, Magrathea shows its effects (who gets which access on how many hosts) and its risk
  class. Higher risk needs a fresh login (step-up) and, with two or more admins, the approval of a second admin.
  You can roll back a revision.
- **Resilience.** Last-known-good configurations, a rollback when a new configuration breaks the connection to
  Magrathea, a fallback certificate for long offline times, more server nodes with Raft.
- **Network services.** Overlay DNS (with systemd-resolved), subnet gateways to site networks, exit nodes for the
  internet traffic, client settings with override rules.
- **Frontends.** A command line (with shell completion), a terminal UI, a local web GUI, an MCP server for AI tools
  (the AI proposes, a human approves), and an Android client.

## Is Magrathea for you?

Magrathea can be a good fit when:

- you want Nebula, but you do not want to operate `nebula-cert`, copy certificates and edit `nebula.yml` on each
  host by hand;
- you want to keep all control on your own hosts: no cloud service, no account at a vendor;
- you like to test new software, you can read Go code or logs when a problem occurs, and you can give feedback.

Magrathea is not a good fit when:

- you need a mature, supported product. Use plain Nebula with your own tools, a managed Nebula service, or a
  mature mesh VPN (for example Tailscale, Headscale or NetBird);
- you need clients for macOS, Windows or iOS. Magrathea has managed clients for Linux and Android only. Devices
  with a plain Nebula (for example Mobile Nebula on iOS) can join as *unmanaged* devices, with less automation;
- you need an independent security audit, a large community, or a guarantee of support and updates;
- you need a management web service on the internet: the web GUI runs only on the local device.

## Status

Read these facts before you decide:

- **Release.** The current release is 0.37.0: server nodes and the edge as Linux packages (`magrathea-server` and
  `magrathea-edge`, deb and rpm, tested on Debian 13, Ubuntu 24.04 and Fedora 43;
  [Installation](doc/installation.md)); the automatic encrypted backups to the spool folder of the nodes, S3 and
  WebDAV, with the owner rule (a second owner), a waiting time of 72 hours for a new remote target with a notice to
  all owners, a signed header of each file (`magrathea backup verify` without the age key), the check of a second
  node and the alerts ([Backups](doc/admin/backups.md)). Limits of the backups: two owners together can send the
  state (encrypted to their recipient) to their target after the waiting time; a compromised credential node reads
  the secrets of the targets; on WebDAV the nodes can delete the files; the notice is not in `magrathea status`, the
  tray and the native Android tab. It has the fixes of the security round SR-2026-12-05b (2 high, 11 medium, 7 low;
  [plan 30](plans/30-security-fixes.md)); S-157 (the frontends trust the credential key of one node) is open for
  0.38. Release 0.36.0: the NetworkManager VPN plugin (connect and disconnect in the network menu
  of the desktop; the tray adds the connection for its user; ADR-0072, [Daily
  use](doc/user/daily-use.md#connect-and-disconnect)); MCP shows all information of the other frontends except the
  sensitive fields ([MCP](doc/admin/mcp.md)); no password and TOTP of Magrathea for the users of an IdP (the setting
  `oidc.local_credentials`, `refused` for a new network; a network from an older release keeps `permitted`:
  [Users](doc/admin/users.md#no-password-and-totp-of-magrathea-for-the-users-of-an-idp)); the login with an IdP in the
  Android app (a Custom Tab); a fix of the frontends: they kept their idle connections to the agent socket, so a tray
  that ran for some minutes blocked all calls of its user ("unexpected EOF"; releases 0.33 to 0.35.1). It has the fixes
  of the security round SR-2026-12-05 (1 high, 2 medium, 11 low; [plan 30](plans/30-security-fixes.md)). Release 0.35.1:
  the Android app reports its version (it reported "dev" since release 0.19). Release 0.35.0: the Linux packages in the
  signed release, the desktop files; the Android device reports its kill-switch settings; the web GUI in the Android
  app; consent documents ([Documents](doc/admin/consent.md)). With 0.35, the device feature `device/consent` moves to
  `enabled` by itself (the quota, then the grace period), also in a network without documents: then the agents before
  0.35 get no new certificate; update the devices, or hold the feature ([Server nodes](doc/admin/server-nodes.md)).
  Release 0.34.0 ([plan 42](plans/42-phase-8a-linux-for-end-users.md), ADR-0071): the Linux packages for devices (deb
  for Debian 13 and Ubuntu 24.04, rpm for Fedora 43, apk with OpenRC for Alpine;
  [Installation](doc/installation.md#the-linux-packages)); the Android app shows the settings "Always-on VPN" and "Block
  connections without VPN" of Android ([Android](doc/user/android.md#use)); `magrathea install` refuses a device without
  polkit; the review of the web GUI. It has the fixes of the security round SR-2026-12-04 (1 high, 10 medium, 6 low;
  [plan 30](plans/30-security-fixes.md)). Release 0.33.2: the device list operates again after the removal of a user who
  had a device (before, it failed for all users; [Users](doc/admin/users.md)). Release 0.33.1: the OIDC login of the
  Android app no longer fails when the app is in the background while the browser shows the IdP, and the QR scanner of
  the app reads the links of invitations (the QR code of the web site of the edge), not only the `MGJ1:` text. Release
  0.33.0 is a security release ([plan 41](plans/41-release-033.md)): a switch "connected / disconnected" in each
  frontend and on Android ([Daily use](doc/user/daily-use.md#connect-and-disconnect)); "Forget network": the device
  revokes itself and deletes its state ([Daily use](doc/user/daily-use.md#forget-network)); webhooks for the events of
  the network ([Webhooks](doc/admin/webhooks.md)); runbooks for incidents ([Runbooks](doc/admin/runbooks.md)); the
  minimal build `magrathea-agent` for devices ([Installation](doc/installation.md#the-minimal-build-for-devices)); and
  polkit decides who may use the agent socket, so that a user at the screen does not need `sudo` (ADR-0069; this opens
  the socket to the user of the active local session, refer to [Devices](doc/admin/devices.md#who-can-join-a-host)). It
  has the fixes of the security round SR-2026-12-03 (1 high, 6 medium, 16 low; [plan 30](plans/30-security-fixes.md)).
  Release 0.32.1 fixed the choices of the guided onboarding in the Android app. Release 0.32.0: the guided onboarding in
  the Android app, the web GUI (the page "Join a network") and the tray ([plan 40](plans/40-guided-onboarding.md)).
  Release 0.31.0 (on the branch `release-0.31`) is a hardening release ([plan 38](plans/38-hardening-031.md)): the keys
  of a Linux device are encrypted with systemd credentials, sealed with the TPM when there is one (ADR-0062); an old
  server node that starts after a recovery stops before it can make a second cluster (ADR-0063); more replicas of the
  edge share the requests (ADR-0064; the Helm chart is tested on k3s with two replicas); the threat model ([plan
  39](plans/39-threat-model.md)); and the guided onboarding on Linux: `magrathea join` without an argument, and the TUI
  on a host that did not join ([Join a device](doc/user/join.md#the-guided-way), ADR-0065). Both have the fixes of the
  security round SR-2026-12-02b ([plan 30](plans/30-security-fixes.md)). Release 0.30.0: the medium and low fixes of the
  security round SR-2026-12-02 ([plan 30](plans/30-security-fixes.md)). Release 0.29.1: the fixes of the two high
  findings of the security round SR-2026-12-02 (an idle device got its certificate through two other calls; the signer
  took key files of the server process into a signer with keys), and two fixes of 2026-12-02 (under the passkey policy
  the CLI proposes a change, and you approve it in the web GUI; the review names the credential nodes). Release 0.29 is
  the desktop app for Linux, `magrathea tray`: a tray icon that shows whether the device is connected or needs your
  attention, notifications, and the web GUI as its window ([Frontends](doc/frontends.md#the-tray), ADR-0061). Release
  0.28: a device that was not used for a long time (the idle limit, by default 30 days), and each user device at the
  latest every 180 days (the confirmation limit), needs a login of its owner on the device, or for a service device the
  confirmation of an admin (ADR-0059, [Devices](doc/admin/devices.md#the-idle-limit-and-the-confirmation-limit)); direct
  paths first (hole punching on, NixOS options for a fixed Nebula port, the hint "should be direct"), and close a tunnel
  to build it again (ADR-0060, plan 36). Release 0.27: the live paths as a graph on the web GUI page "Topology",
  `magrathea admin paths -dot` and the TUI view "Paths"; the device tables hide the revoked devices by default; a login
  on a device of another user shows the admin pages read-only; the Android app connects again after its certificate
  expired while the VPN was off. Release 0.26.0 has the last security backlog of [plan 30](plans/30-security-fixes.md)
  (the edge trusts only the credential nodes that the voters signed, ADR-0058; after the update of all nodes from 0.25,
  run `magrathea admin node credential-roles` one time) and new designs of the frontends: the web GUI with a grouped
  navigation, a header with the waiting work and a dashboard; the TUI with a header bar, counters, one table style and a
  review in sections; the Android app with a Material 3 theme and the tabs Home, Network, Admin and Settings. Release
  0.25.1 has the fixes of a security review of the live paths. Release 0.25 is the topology view ([plan
  34](plans/34-topology.md)). `magrathea status -peers` shows for each tunnel of a device whether it is direct or goes
  through a relay; the web GUI has the page "Topology" (the server nodes, the groups, the gateways and the exit nodes,
  the path between two hosts by the policy, and the live paths); the CLI has `admin topology`, `admin path` and `admin
  paths`, and MCP the tools `get_topology` and `get_paths`. The reports of the devices are off by default (ADR-0056).
  Release 0.24, with the patch release 0.23.1: the fixes of two security assessments of 2026-12-01 ([plan
  30](plans/30-security-fixes.md)). 0.23.1 corrects the debug consent, SCIM (no session after a deactivation, the order
  of a PATCH), back-channel logout with a key claim such as `oid`, the SCIM token in the relay of the edge (update the
  edge first, [the edge](doc/admin/edge.md#the-update-from-release-0230-or-older)) and the queue of the edge. 0.24
  removes the legacy mode of the signer, gives the signer its own clock and the lifetimes that the voters sign, makes
  the roles of a user wait on a new OIDC device until an approver confirms it (ADR-0057), and has a longer verification
  code. Release 0.23 added SCIM 2.0 through the edge ([users](doc/admin/users.md#scim)): the IdP creates and deactivates
  the OIDC users and sends its groups; a brake holds mass deactivations for a human. Releases 0.21 and 0.22 added OIDC
  (identity providers, identity rules in CEL, the liveness) and the edge, the optional public component ([the
  edge](doc/admin/edge.md)): the discovery by domain (`magrathea join acme.org`), access requests without a token, the
  OIDC redirect through the edge, back-channel logout and ACME. This completes Phase 7 ([plan
  32](plans/32-phase-7-oidc-edge-scim.md)). Tested in VM tests with Keycloak, with Pebble as the ACME CA and with a SCIM
  client; not tested: a real Entra ID or Okta tenant, and the OIDC redirect through the edge. The roadmap is in [plan
  05](plans/05-roadmap.md). There is no promise of compatibility before release 1.0. Each release migrates the state of
  the server nodes automatically; an older binary refuses a newer state.
- **Who makes it.** One maintainer, with an AI coding agent: most of the code, the tests and the documentation are
  written by the agent, under the direction and the decisions of the maintainer (`Co-Authored-By` in the git
  history). There is no team, no company, and no service level.
- **Tests.** Each change has unit tests, and the network functions have NixOS VM tests with real hosts (more than
  20, for example the cluster, routing, DNS, the GUI with a headless browser, and the tutorial of this
  documentation). The Android app is tested in the
  emulator. Other Linux distributions than NixOS, real phones and real security keys are mostly not tested; the
  documentation marks the parts that are not tested. A test on real hardware or with a real IdP gets a row with the
  device, the date and the tag in [plan 14](plans/14-testing.md#tests-outside-check-release-0231-s-07) (from release
  0.23.1; there is no such record for the earlier exit tests on phones).
- **Security.** The design puts security first (ADR-0002, ADR-0014): the server nodes check the signatures of all
  changes, and no control depends on the client. An internal security review of release 0.11 (not an independent
  audit) found 46 points. Releases 0.13 and 0.14 fix them; [plan 30](plans/30-security-fixes.md) has each point
  and its fix. Release 0.14 also adds the encrypted backup and the restore of a lost network. Release 0.15 adds the
  functions to move a network that was made by hand with Nebula (refer to the
  [migration guide](doc/admin/migration.md)). Release 0.16 puts all admin functions into the web GUI (refer to
  [Frontends](doc/frontends.md#the-web-gui)), and a change that needs new agents waits until most devices have
  them (refer to [Server nodes](doc/admin/server-nodes.md#device-features)). Release 0.17 adds the admin functions
  of the Android app, the debug mode (refer to [The debug mode](doc/admin/debug.md)), the mode `auto-restricted`
  for new devices (refer to [Devices](doc/admin/devices.md)) and the removal of a user (refer to
  [Users](doc/admin/users.md)). A second internal review (2026-11-29) found that one compromised server node could
  issue each certificate. Releases 0.17.1 and 0.17.2 add limits against an overload of the API; release 0.18
  lets the signer of a node issue only what a majority of the voters signed, and numbers its issue log, so that the
  cluster finds a certificate that is not in the log (refer to
  [Server nodes](doc/admin/server-nodes.md#entitlements-one-compromised-node-can-not-mint-certificates)).
  The entitlements protect only with two or more voters: with one voter, that node is the majority (`admin node
  list` warns from release 0.24). Two external AI-made assessments (2026-12-01, not an independent audit) found
  more points; releases 0.23.1 and 0.24 fix the urgent ones, and plan 30 lists the rest. The security rounds of
  2026-12-02 (internal, made by AI reviewers with a fixed standard; not an independent audit) found 5 high points in
  total; 0.29.1, 0.31 and 0.32 fix them. The round of 2026-12-03 found one high point (a compromised credential node
  could keep the lease of the OIDC refresher for years); 0.33 fixes it and all other points of the round.
  An attacker with root on a node still has the key of its CA. Report a vulnerability by email, not in a public
  issue: refer to [SECURITY.md](SECURITY.md).
- **Nebula.** Magrathea embeds Nebula 1.12 with one patch (a firewall reload that removes a rule must also stop
  the running flows of that rule; refer to [`third_party/`](third_party/README.md)). The patch is not reported to
  the Nebula project yet.
- **Hosting.** The repository is on a private host; there are no public release downloads yet.

## Get started

- [Getting started](doc/getting-started.md): a network with one server node and two clients, and a policy that
  lets one client reach a service on the other one. About 30 minutes.
- [Documentation](doc/README.md): the concepts, the installation, the guide for admins and the guide for users.

## Development

You need Nix with flakes. The devshell has Go, the linters, the pinned Nebula and the release tools:

```sh
nix develop          # or: direnv allow
check                # all checks: Go tests, lint, VM tests, release build (about one hour)
vm-test e2e-basic    # one NixOS VM test
nix build            # the binary for this host
nix build .#release  # the release tarballs and SHA256SUMS
```

- [`AGENTS.md`](AGENTS.md) has the rules of the project: how we decide, write, test and commit.
- New files must be in git (`git add`) before `check`, because Nix sees only the tracked files.
- The release procedure is in [`release/README.md`](release/README.md).
- The design is in [`plans/`](plans/README.md), the decisions in [`adr/`](adr/README.md), the open questions in
  [plan 06](plans/06-open-questions.md), and the presentation in [`docs/`](docs/README.md).

## License

Magrathea is available under the terms of the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.

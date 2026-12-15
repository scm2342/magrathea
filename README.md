<p align="center"><img src="docs/logo/magrathea.svg" alt="The Magrathea logo: a planet under construction, half built from plates, half a wireframe of network nodes" width="180"></p>

<p align="center">
<a href="https://github.com/scm2342/magrathea/releases"><img src="https://img.shields.io/github/v/release/scm2342/magrathea" alt="The latest release"></a>
<a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT OR Apache-2.0"></a>
<a href="https://github.com/scm2342/magrathea/actions/workflows/fast-checks.yml"><img src="https://github.com/scm2342/magrathea/actions/workflows/fast-checks.yml/badge.svg?branch=main" alt="The fast checks on main"></a>
<a href="https://scorecard.dev/viewer/?uri=github.com/scm2342/magrathea"><img src="https://api.scorecard.dev/projects/github.com/scm2342/magrathea/badge" alt="OpenSSF Scorecard"></a>
</p>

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
- **Frontends.** A command line (with shell completion), a terminal UI, a local web GUI, a tray for the desktop
  (Linux) and the menu bar (macOS), an MCP server for AI tools (the AI proposes, a human approves), and an Android
  client.

## Get started

- [Getting started](doc/getting-started.md): a network with one server node and two devices, and a policy that
  lets one device reach a service on the other one. About 30 minutes.
- You got an invitation from your admin: [Join a device](doc/user/join.md) (Linux, macOS) or
  [Android](doc/user/android.md).
- [Documentation](doc/README.md): the concepts, the installation, the guide for admins and the guide for users.

## Is Magrathea for you?

Magrathea can be a good fit when:

- you want Nebula, but you do not want to operate `nebula-cert`, copy certificates and edit `nebula.yml` on each
  host by hand;
- you want to keep all control on your own hosts: no cloud service, no account at a vendor;
- you like to test new software, you can read Go code or logs when a problem occurs, and you can give feedback.

Magrathea is not a good fit when:

- you need a mature, supported product. Use plain Nebula with your own tools, a managed Nebula service, or a
  mature mesh VPN (for example Tailscale, Headscale or NetBird);
- you need clients for Windows or iOS, or a signed client for macOS with an exit node. Magrathea has managed clients
  for Linux, Android and macOS (a device without an exit node; the binary has no signature of Apple). Devices
  with a plain Nebula (for example Mobile Nebula on iOS) can join as *unmanaged* devices, with less automation;
- you need an independent security audit, a large community, or a guarantee of support and updates;
- you need a management web service on the internet: the web GUI runs only on the local device.

## Status

- **Release 0.47.0:** for friends and other early users (0.45 was the soft release); the installation from the
  public channels is tested. Linux (CLI, TUI, web GUI, tray, MCP: each function in each of them), Android, and macOS
  as a device (not signed by Apple; no exit node; the join through an IdP and local hooks). Packages for Debian, Ubuntu,
  Fedora and Alpine, signed apt and dnf repositories and a Homebrew tap; server nodes and the edge as packages;
  automatic encrypted backups; approval requirements for each risk class; the network configuration as a file (with a
  CI job as a proposer); consent documents, device grants and attestations; on Linux the firewall mode of a gateway or
  an exit node; local hooks; the image of the edge on ghcr.io with a signed digest; post-quantum keys for the
  backups; Kubernetes Services as devices of the overlay (an operator and a proxy for each Service; tested with k3s
  only). The changes of each release are in the [changelog](CHANGELOG.md), the roadmap in
  [plan 05](plans/05-roadmap.md). There is no promise of compatibility before release 1.0. Each release migrates the
  state of the server nodes automatically; an older binary refuses a newer state.
- **Who makes it.** One maintainer, with an AI coding agent: the agent writes most of the code, the tests and the
  documentation, under the direction and the decisions of the maintainer (`Co-Authored-By` in the git history).
  There is no team, no company, and no service level.
- **Tests.** Each change has unit tests, and the network functions have more than 50 NixOS VM tests with real hosts
  (for example the cluster, routing, DNS, the GUI with a headless browser, the packages on Debian, Ubuntu and Fedora,
  and the tutorial of this documentation). The Android app is tested in the emulator. Real phones, real IdPs and real
  security keys are mostly not tested; the documentation marks the parts that are not tested, and
  [plan 14](plans/14-testing.md#tests-outside-check-release-0231-s-07) records the tests on real hardware.
- **Security.** The design puts security first (ADR-0002, ADR-0014): the server nodes check the signatures of all
  changes, and no control depends on the client. There is no independent audit. Internal reviews and security rounds
  made by AI reviewers with a fixed standard found points, and the releases fixed them: [plan
  30](plans/30-security-fixes.md) has each point and its fix. Known limits: an attacker with root on a server node
  has the key of its CA; with one voter, that node is the majority. Report a vulnerability by email, not in a public
  issue: refer to [SECURITY.md](SECURITY.md).
- **Nebula.** Magrathea embeds Nebula 1.12 with one patch (a firewall reload that removes a rule must also stop the
  running flows of that rule; refer to [`third_party/`](third_party/README.md)). The flaw is reported to the Nebula
  project; the patch stays until a release of Nebula has a fix.
- **Hosting.** GitHub (`github.com/scm2342/magrathea`). The release files are signed with minisign, the metadata of
  the apt and dnf repositories with GPG ([release/README.md](release/README.md)).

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
- GitHub Actions runs only the fast checks (the badge "fast-checks"). The full `check`, with the VM tests and the
  Android emulator, runs locally before each push.
- The release procedure is in [`release/README.md`](release/README.md).
- The design is in [`plans/`](plans/README.md), the decisions in [`adr/`](adr/README.md), the open questions in
  [plan 06](plans/06-open-questions.md), and the presentation in [`docs/`](docs/README.md).

## License

Magrathea is available under the terms of the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.

The binaries also contain other software (the Go standard library, the Go modules and, in the Android app, the
Android libraries) under its own licenses (MIT, BSD, Apache-2.0, MPL-2.0). `magrathea licenses` shows their texts;
the packages and the tarballs have them in the file `THIRD_PARTY_NOTICES`, and the Android app in Settings, About,
Licenses.

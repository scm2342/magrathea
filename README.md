<p align="center"><img src="docs/logo/magrathea.svg" alt="The Magrathea logo: a planet under construction, half built from plates, half a wireframe of network nodes" width="180"></p>

<p align="center">
<a href="https://github.com/scm2342/magrathea/releases"><img src="https://img.shields.io/github/v/release/scm2342/magrathea" alt="The latest release"></a>
<a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT OR Apache-2.0"></a>
<a href="https://github.com/scm2342/magrathea/actions/workflows/fast-checks.yml"><img src="https://github.com/scm2342/magrathea/actions/workflows/fast-checks.yml/badge.svg?branch=main" alt="The fast checks on main"></a>
<a href="https://scorecard.dev/viewer/?uri=github.com/scm2342/magrathea"><img src="https://api.scorecard.dev/projects/github.com/scm2342/magrathea/badge" alt="OpenSSF Scorecard"></a>
</p>

# Magrathea

Magrathea manages [Nebula](https://github.com/slackhq/nebula) overlay networks: the certificate authority, the
certificates, one firewall policy for all hosts, and the enrollment of devices. It runs on your own server hosts, next
to the lighthouses. Magrathea is not in the data path: the tunnels continue when it is not available.

> **Warning:** Magrathea is early software without a stable release. Formats, commands and behavior can change between
> releases. Errors can stop your network or make it less secure. Use it only for a test network or a home lab, and
> keep another way to reach your hosts. There is no warranty (refer to the [licenses](#license)).

## What it does

- **Certificates.** A CA on each server node, an optional offline root key, Nebula v2 certificates. The agents renew
  the certificates. You set an *outage budget* (the time that the network operates without a server node), and
  Magrathea calculates the lifetimes from it.
- **Policy.** One policy for the network, for example `allow from group:web to group:db tcp/5432`. Magrathea compiles
  the Nebula firewall of each host. The default is deny.
- **Enrollment.** A join file, a text or a QR code. The admin approves new devices, and each device checks that it
  joins the correct network.
- **Reviewed changes.** Each change is a change set, signed by the device of the admin, in a hash chain. Before a
  change applies, Magrathea shows its effects and its risk class. A higher risk needs a new login and, with two or more
  admins, the approval of a second admin. You can roll back a revision.
- **Resilience.** Last-known-good configurations, a rollback when a new configuration breaks the connection, a
  fallback certificate for long offline times, more server nodes with Raft.
- **Network services.** Overlay DNS, subnet gateways, exit nodes, client settings.
- **Frontends.** A CLI, a terminal UI, a local web GUI, a tray (Linux, Windows) and the menu bar (macOS), an MCP
  server for AI tools (the AI proposes, a person approves), and an Android app. The web GUI runs only on the local
  device; there is no management service on the internet.
- **Applications.** The C library `libmagrathea-embed` (Linux with glibc) puts Nebula into the process of an
  application: an instance of a workload class, a service of the overlay without a port on its host.
  `magrathea workload run` (Linux) makes an instance for each executable, also a shell script: one process for each
  connection, with the identity of the caller in its environment.
- **Device checks of another system.** A device management system can be a *gatekeeper*: with a signed verdict, it
  restricts a device of its scope, and it ends only its own restriction. It can not give a device more access. A limit
  (the brake) holds its restrictions when they are too many. Magrathea itself does not examine or manage a device.
- **Diagnosis.** For a problem of the network, the user of a device can record a local diagnostic capture. The capture
  stays on the device.

## Platforms

| Platform | Roles | Limits |
|----------|-------|--------|
| Linux | All functions | |
| Android | A device | |
| macOS | A device | No exit node. The binary has no signature of Apple. |
| OpenBSD, FreeBSD (amd64) | A device, a gateway, a server node | No exit node in use. The host admin configures pf. The keys are files. |
| Windows 10 and 11 | A device | No exit node. The binary has no signature of Microsoft. |
| iOS | No client | Use a plain Nebula as an *unmanaged* device, or a WireGuard app as a *peer* of a WireGuard bridge. |

**Root on the host of a WireGuard bridge can read the traffic of the peers of the bridge.**

## Get started

- [Getting started](doc/getting-started.md): one server node, two devices, and a policy for a service. About 30
  minutes.
- You have an invitation from your admin: [join a device](doc/user/join.md) (Linux, macOS, Windows) or
  [Android](doc/user/android.md).
- [Documentation](doc/README.md): the concepts, the installation, the guides for admins and for users.

## Status

- **Release 0.59**, for early users. There is no promise of compatibility before release 1.0. A release can migrate
  the state of the server nodes; an older binary refuses a newer state. The changes are in the
  [changelog](CHANGELOG.md), the roadmap in [plan 05](plans/05-roadmap.md).
- **Tests.** Unit tests, and more than 50 NixOS VM tests with real hosts. The Kubernetes Services are tested only with
  k3s. OpenBSD, FreeBSD and Windows are tested in VMs, outside the automatic check. Real phones, real IdPs and real
  security keys are mostly not tested, and a gatekeeper is tested only with the client of Magrathea, not with a real
  device management system. The documentation marks these parts, and
  [plan 14](plans/14-testing.md#tests-outside-check-release-0231-s-07) records the tests on real hardware.
- **Security.** There is no independent audit. Security rounds by AI reviewers with a fixed standard found points, and
  the releases fixed them ([plan 30](plans/30-security-fixes.md)). An attacker with root on a server node has the key
  of its CA; with one voter, that node is the majority. Report a vulnerability by email, not in a public issue
  ([SECURITY.md](SECURITY.md)).
- **The identity of the caller.** The backend of a service can get the user, the device and the groups of each caller.
  In the normal case, the number of the callers has no limit: the identity comes from the certificate of the caller.
  This starts approximately 31 days after the update of all server nodes, or after the start of a new network. Before
  that, and for a service with `identity: strict`, a service has at most 2000 callers
  ([the two modes](doc/admin/service-identity-modes.md)).
- **Nebula.** Magrathea embeds Nebula 1.12 with five patches ([`third_party/`](third_party/README.md)). Three
  of them close security flaws of Nebula: without them, a running flow continues after the removal of its rule, or after
  its peer lost the group that the rule needs. They stay until a release of Nebula fixes the flaws.
- **Who makes it.** One maintainer with an AI coding agent. The agent writes most of the code, the tests and the
  documentation; the maintainer directs and decides (`Co-Authored-By` in the git history). There is no team, no
  company and no service level.
- **Releases.** On GitHub. The release files are signed with minisign, the metadata of the apt and dnf repositories
  with GPG ([release/README.md](release/README.md)).

## Development

You need Nix with flakes. The devshell has Go, the linters, the pinned Nebula and the release tools.

```sh
nix develop          # or: direnv allow
check                # all checks: Go tests, lint, VM tests, release build (about one hour)
vm-test e2e-basic    # one NixOS VM test
nix build            # the binary for this host
nix build .#release  # the release tarballs and SHA256SUMS
```

- [`AGENTS.md`](AGENTS.md): the rules of the project (decisions, writing, tests, commits).
- Run `git add` on new files before `check`: Nix sees only the tracked files.
- GitHub Actions runs only the fast checks. The full `check` (with the VM tests and the Android emulator) runs locally
  before each push.
- [`release/README.md`](release/README.md): the release procedure. [`plans/`](plans/README.md): the design.
  [`adr/`](adr/README.md): the decisions. [Plan 06](plans/06-open-questions.md): the open questions.
  [`docs/`](docs/README.md): the presentation.

## License

Magrathea is available under the terms of the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.

The binaries also contain other software (the Go standard library, the Go modules, and the Android libraries in the
app) under its own licenses (MIT, BSD, Apache-2.0, MPL-2.0). The texts: `magrathea licenses`; the file
`THIRD_PARTY_NOTICES` in the packages and the tarballs; Settings, About, Licenses in the Android app.

# 14 – Testing

This document describes how we test Magrathea: the test levels, the environments, the tests for each phase, and
how a developer or an AI agent runs the tests. Refer to ADR-0032.

## Principles

- **Test at the lowest level that can find the error.** Unit tests for logic, VM tests for the network.
- **One command for each test, everywhere.** Developers, CI and agents use the same `nix build` or `nix flake check`
  commands (ADR-0005).
- **No test needs root on the host.** Tests that need network namespaces, TUN devices or more than one host run in
  NixOS VMs. The Nix daemon builds and runs these VMs (ADR-0032).
- **Deterministic tests.** The code reads the time through a clock interface and random values through a source
  that tests can set. Tests use fixed seeds, a test CA and a fake clock. A flaky test is a bug.
- **Each security control has a negative test.** Each item of ADR-0027 has a test that shows the rejection (for
  example, an older manifest, a replayed request, a change set without a valid signature).
- **The resilience guarantees are tests.** Each guarantee in 08 has one or more tests in the matrix.

## Test levels

| Level | What | Tools | Where |
|-------|------|-------|-------|
| Unit | Functions and packages | `go test` | host |
| Property | Invariants with random inputs: the compiler always adds the invariants; the reachability diff is the difference of two sets; `FSM.Apply` gives the same state on each node | `testing/quick` or `rapid` | host |
| Golden | Compiler output (`config.yml` for each host) for example networks; review texts | golden files in the repository | host |
| Fuzz | All parsers of untrusted input: join descriptor, `MGJ1:`, policy language, signed requests, cluster manifest, API messages; from release 0.13 `FSM.Apply` (each command type and each operation, `FuzzApply`) and the snapshot restore (`FuzzRestore`) | Go native fuzzing | host; the check `fuzz` runs the state machine, the restore and (release 0.31) the parsers of the join text, the node request and the root request for 10 to 30 s each, and (release 0.33, E-07) each other target for 5 s, also the new targets of the identity rules, `dns.json`, `routing.json` and the Nebula configuration of a server; release 0.60: `FuzzFromCert` (the identity of the caller from a certificate, against the table; 10 s), `FuzzGatekeeperBatch` (the signed batch of a gatekeeper in the state machine), `FuzzVerifyProof` (the proof of a device ID) and `FuzzVerifyHost` (the signed identity for a backend on the host of the proxy); `FuzzIdentityOracle` only in `fuzz-long` (an input takes some seconds); the check `fuzz-targets` refuses a target that is not in the list of `fuzz-long`; `fuzz-long` runs all targets and copies the 50 smallest inputs of each corpus into `testdata/fuzz/<target>/` (the owner commits them); `go-test` runs the seeds and these inputs |
| Static | `golangci-lint` (the standard linters, `.golangci.yml`) and `govulncheck` (the called vulnerabilities, with a pinned copy of the database: `nix/vulndb.nix`, the devshell command `update-vulndb`); release 0.13, plan 30 | the checks `golangci-lint` and `govulncheck`; `go-mod-tidy` (release 0.31: `go mod tidy -diff`, the Go modules from a fixed-output derivation that `update-vendor-hash` updates) | Nix |
| Integration | Server and agents with real Nebula in network namespaces, in **one** VM. Fast tests: enrollment, renewal, revocation, reachability matrix against the policy | Go test driver + `ip netns`, inside a NixOS VM test | Nix daemon (VM) |
| System | More than one VM with a virtual network: clusters, partitions, recovery, upgrades | `nixosTest` | Nix daemon (VM) |
| Consistency | Linearizability of the replicated state under partitions and crashes: unique IPs, single-use tokens, revocations, change sets | Jepsen-style history check (for example, `porcupine`) in a system test | Nix daemon (VM) |
| Upgrade | Version N-1 and N in one cluster; a node that cannot apply a command stops after B (08) | system test with two builds | Nix daemon (VM) |
| Compatibility | The pinned Nebula version; v1 and v2 certificates together; external mode with the Nebula package of the distribution | integration and system tests | Nix daemon (VM) |
| Scale | Renewal storm after an outage; 10,000 and 100,000 simulated devices (agent simulator without Nebula); size of the CA bundle and the blocklist | load generator + metrics (12) | VM or a large CI runner |
| Security | `govulncheck`, license check (ADR-0029), `golangci-lint` with security rules, negative tests of ADR-0027 | Nix checks | host and VM |
| Android | Core library through gomobile; app on an emulator: join, VPN, renewal | Gradle tests, Android emulator | CI runner with KVM (Phase 5) |
| Platform | Builds of all targets; tests by tier (09) | Nix cross builds, platform runners | CI |

## Environments

| Environment | Needs | Use |
|-------------|-------|-----|
| Host | Go toolchain from the devshell | unit, property, golden, fuzz |
| One VM with namespaces | Nix daemon with the `kvm` and `nixos-test` features | integration tests (fast: approximately 40 seconds for a cold start of a small test) |
| More than one VM | the same | system, consistency, upgrade, resilience matrix (08) |
| Windows VMs (plan 52 §5, ADR-0082) | the same, and the Windows ISO of the owner in the local Nix store | the levels A and B of Windows (`check-windows`, `windows-level-b`); not in `check`, not on nixbuild.net |
| Local test cluster (`run-cluster`) | root or KVM in the session of the developer | interactive work with MCP (11). Not available in a sandboxed agent session |

### Tests in a sandbox (AI agents)

An agent can run in a sandbox (for example, nono) that does not permit user namespaces or `/dev/kvm`. Do not
weaken the sandbox for tests. The Nix daemon runs outside the sandbox and runs the VM tests. Thus, an agent runs
all levels except the interactive test cluster:

```
nix build -L .#checks.x86_64-linux.<test>       # one test, with the log
check                                            # all checks (nix flake check -L --keep-going; at most 4 builds)
check-status                                     # the progress of the running or last check
nix log <derivation>                             # log of an earlier run
```

`check` runs at most 4 builds at once (`MAGRATHEA_CHECK_JOBS`): with the 20 builds of the host, the VM tests got
too little CPU, and the browser of the VM test `gui` timed out. The limit was 6 until 2026-12-20: with 62 VM tests,
each of three full checks failed three other VM tests under load (refer to "The duration of the check"; the owner).
It writes the log into `.cache/check/<time>.log` (`latest.log` is a link to the newest) and the progress into
`.cache/check/status.txt` (`nix/check-log.py` reads the events of `nix --log-format internal-json`). Use
`watch -n 10 check-status` in a second terminal.

- Put diagnostic output into the test log (for example, `print(machine.succeed("magrathea debug …"))`). The log is
  the only output of a VM test.
- To run a test again without a change of its inputs, use `nix build --rebuild`.

### Checks on nixbuild.net (a trial)

The devshell command `check-remote` runs the same checks on nixbuild.net, a remote Nix build service that the
maintainer pays by CPU time, or on another remote store (`$MAGRATHEA_REMOTE_STORE`, for example the remote builder
`ssh-ng://nixda`). The evaluation is local; `nix copy --derivation` copies the derivations of all checks to the
remote store (default `ssh-ng://eu.nixbuild.net`; `nix build --eval-store auto` alone copied only a part of them, and
the other checks failed with "don't know how to build these paths"), then `nix build --eval-store auto --store <store>
--keep-going` of each check runs all builds there, also the VM tests (the features `kvm` and `nixos-test`). A store
that does not trust the user can ignore `--keep-going`: then the first failed build stops the run.
It is not a CI server (ADR-0034): the developer starts it. The source
of Magrathea goes to the store.

The command passes only when each output of the checks is valid in the remote store after the build
(`nix-store --check-validity`). Until 2026-12-17 the command used `nix flake check` with `--eval-store auto` and
`--store`: that copies no derivation to the remote store, gets no missing output from it, builds nothing and passes.
Thus, no earlier run of `check-remote` built anything on the service. The check `check-remote-rules` tests the
command with a stub of `nix`: a failed remote build fails it, outputs that are not in the store fail it, and the
derivations must go to the remote store. The log
and the status are the same as of `check` (`.cache/check/`, `check-status`).

Nix connects as the user, not as the Nix daemon. Thus, the user needs only this in `~/.ssh/config` (a key that is
in the account of nixbuild.net, without a passphrase or in the SSH agent):

```
Host eu.nixbuild.net
  ServerAliveInterval 60
  IdentityFile ~/.ssh/nixbuild
```

and the host key of the service in `~/.ssh/known_hosts` (from the documentation of nixbuild.net). Not tested yet:
the cost of one run, and the Android emulator test on the service.

### The duration of the check (the base for a comparison with `check-remote`)

The local full `check` (the machine of the maintainer, at most 4 builds at the same time). The start and the end
are from `check-status`; the number of builds is the count of `nix` (all derivations, also the small ones). A change
of `README.md`, `doc/` or `mobile/` changes the source of all VM tests, so each of these runs built all of them.

| Date | Commit | Builds | Duration | Failed | Note |
|------|--------|--------|----------|--------|------|
| 2026-12-19 | `1f33dbb6` | 1517 | 84 min 21 s | 3 | `TestStopDuringLongPoll` (load), `android-emulator` (an ANR under load; passed alone), `device-services` (the bug S-462) |
| 2026-12-19 | `d25a2603` | 1442 | 84 min 11 s | 3 | `consent` (a bug: the start of a CA certificate after the clock of the server), `routing` and `device-services` (load: the enrollment hung 13 s, a QEMU stopped; both passed alone) |
| 2026-12-19 | `566f845a` | 1332 | 78 min 45 s | 3 | `node-routing` (the join before the first leader: load), `e2e-basic` (db wrote no generation for 33 s after its key rotation; alone 0.13 s: probably a stall of the disk, not proven), `android-emulator`; all three passed alone. Partly cached from the runs before: not comparable |
| 2026-12-22 | `e3a65f05` | 2192 | 97 min | 9 | `TestParseConfig` of `internal/k8sproxy` (a test without the field `Unix` of plan 64, fixed), `TestLoginTimingUnknown` (load; passed alone), the chain of `vm-test-run-gui` (a dependency failed; it built alone) |
| 2026-12-22 | `97ad757a` | 1619 | 82 min 57 s | 1 | `backup-targets`: the copy of the backup to the laptop in base64 parts over the shell lost 26 kB; the test now copies through the shared directory of the driver (0f26d323) and passed alone |
| 2026-12-23 | `7327b849` (the branch `release-0.52`, 0.52.1) | 1624 | 95 min 39 s | 0 | |
| 2026-12-24 | `b5886eb7` (`check-remote` on `ssh-ng://nixda`, hactar) | 2587 | 136 min 59 s | 0 | Not comparable: each of the 57 builds that nixda sent to the EC2 pool came back after 10 to 34 minutes without a result and was built on hactar (3 jobs); the bug report is in the nixda repository. The two runs before found the faults of a34e19cb, 5e228029 and b5886eb7 |
| 2026-12-25 | `17d78b09` (`check-remote` on `ssh-ng://nixda`) | not recorded | 27 min | 3 | the chain of `core-aar` (the Android core got gvisor through `internal/overlayproxy`, fixed in 5039987f); `vm-test-run-gui` did not run (it waits for the Android core) |
| 2026-12-25 | `3eb94304` (`check-remote`) | 1720 | 46 min 25 s | 1 | `gui`: three texts of the usability round 2 (8b8d05d7). The log of `upgrade-v0.53.1` stops after 21 s and the status does not count it as failed: the result of that build is not clear |
| 2026-12-25 | `8b8d05d7` (`check-remote`) | 81 | 42 min 34 s | 1 | `upgrade-v0.53.1`: the test expected the keys of the ConfigMap before S-520 (b895cbbc) |
| 2026-12-25 | `b895cbbc` (`check-remote`) | 1 | 27 min 58 s | 0 | the result of `upgrade-v0.53.1` came from the local build of the same derivation |
| 2026-12-28 | `4aa798a6` (`check-remote`) | 274 | 108 min 55 s | 0 | after two runs with one failed test each (42 min, 2172 builds; 25 min, 1754 builds) |

Each of the three runs failed three other VM tests under load, and each of them passed alone: with 62 VM tests, 6
builds at the same time are at the limit of the machine (the VMs needed up to 2 minutes 40 seconds to start).
Earlier local runs took 65 to 95 minutes for approximately 1350 builds. The first run on a remote store (`nixda`,
2026-12-17) stopped after 20 minutes and 58 builds at a limit of 32 vCPUs. A run of `check-remote` on nixbuild.net
on the same commit is open: record it in this table (the duration, the builds, the CPU time and the cost).

### The source of the VM tests (release 0.52, question 536; IDEA-0056)

A VM test builds again only when a file changes that can change its result. The steps of IDEA-0056:

1. `mobile/` goes out of the source of the binary of the VM tests. `go-test`, `golangci-lint` and the vendor
   directory keep it.
2. The binary of the VM tests has no embedded documentation (a build tag, for example `magrathea_nodocs`, with one
   stub page). The release, the packages, `go-test` and one VM test that calls `magrathea docs` use the full build.

The result: a change of `README.md`, `doc/` or `mobile/` builds no VM test again (except that one test). Record the
duration of the next full check in the table above.

Done (release 0.52 step e):

- `nix/magrathea.nix` has the argument `docs` (default `true`). The source of the binary has no `mobile/`. The
  vendor directory and the Go checks (`go-test`, `golangci-lint`, `govulncheck`, `fuzz`, `go-mod-tidy`,
  `notices-up-to-date`) use `passthru.fullSrc`: with `mobile/`, `README.md` and `doc/`. The vendor directory keeps its
  name `magrathea-go-modules` and its hash. It is a fixed-output derivation: a change of its source changes its
  derivation, but not its output, and thus not the output of the binary.
- `docs = false` (the packages `magrathea-nodocs` and `magrathea-agent-nodocs`): the build tag `magrathea_nodocs`
  (`docs_nodocs.go`: one stub page `README.md` instead of `docs.go`), a source without `README.md` and `doc/`, and no
  `go test` in the build (the tests of `cmd/magrathea` read `doc/`; `go-test` runs them).
- All VM tests use these builds: the checks, `slowChecks`, level B of the BSDs, levels B and C of macOS, the server
  node of `android-emulator-test`, the images of the VM tests (`legacyPackages.testImages`) and the packages of the
  VM tests (`pkgOf`, with a stub `README.md` in `/usr/share/doc`). Only the VM test `mcp` (`read_documentation`) uses
  the full build.
- The release, `release-repo`, `linux-packages`, the images `edge-image` and `k8s-image` (and their OCI layouts), the
  Android builds and `gen-up-to-date` do not change: they use the full build or their own source.
- The check `nodocs-same-commands` compares the two builds: `magrathea -h`, `magrathea version` and `magrathea
  completion bash` are equal; `magrathea docs` of the build without the documentation lists the stub page.
  `go-test` compiles the tag (`go vet -tags magrathea_nodocs`).
- The check `module-firewalls` writes the output paths of the two systems, not their derivation paths: the path of
  a derivation changes with the derivation of the vendor directory.

The measured effect (2026-12-22): the output paths of the 101 checks and packages (`nix eval`), before and after
one line more in `README.md`, `doc/concepts.md` and `mobile/core.go`. Of the VM tests, only `mcp` and
`android-emulator` (the app has `mobile/`) changed. The other changed outputs are not VM tests: the full build and
the release (`magrathea`, `magrathea-agent`, `release`, `linux-packages`, the images, the Android builds), the Go
checks (`go-test`, `golangci-lint`, `govulncheck`, `fuzz`, `go-mod-tidy`, `notices-up-to-date`), `desktop-files`,
`release-tool-rules` and `nodocs-same-commands`. Before, all VM tests changed. The paths of the derivations of the
VM tests change (the derivation of the vendor directory is an input), but Nix builds again only when an output path
changes.

## Tests for each phase

| Phase | Tests that start in this phase |
|-------|--------------------------------|
| 0 | The spikes as VM tests (`plans/spikes/`, `nix/tests/`). Smoke test `netns-smoke`: namespaces, TUN and Nebula in one VM (done). |
| 1 | Unit, property, golden and fuzz tests for the core. Integration harness in one VM. Negative tests for ADR-0027. Resilience tests for one node. Security checks in CI. Module test `e2e-basic` (3 VMs with the NixOS module: init, join, quarantine, approve, policy, renewal after 1/4 of the lifetime and not earlier, revocation closes the tunnel; done in step 7e). The netns harness with the reachability matrix: `netns-matrix` (step 9f, done). |
| 2 | Golden tests for the review texts and the reachability diff. DNS tests (split mode, stub resolver cache without nodes). MCP tool tests. |
| 3 | System tests with 3 and 5 nodes, the full resilience matrix (08), consistency tests, upgrade tests, scale tests for renewals. |
| 4 | Gateway and exit node tests: reachability through routes, no access to the local networks of the exit node, kill switch, routing loops (VM test `routing`, release 0.7). Client settings (VM test `settings`, release 0.8). Unmanaged Nebula clients: the plain Nebula of nixpkgs with the files of both ways, the policy on the managed side, the renewal, a revocation (VM test `unmanaged`, release 0.9). A server node as a gateway and as an exit node, behind the gate (VM test `node-routing`, release 0.9.5). |
| 5 | Android core tests and emulator tests. From release 0.35 (plan 46 §5.2) the emulator test also opens the web GUI of the app after the login of the owner (the warning, the pages in the dump of the screen), checks `FLAG_SECURE`, sends the request of another app to its port (HTTP 404 without text) and closes it with the back key (the port closes). |
| 6 | Web GUI tests (component tests and browser tests against the local web server). WebAuthn with a virtual authenticator. |
| 7 | OIDC tests against a local IdP in a VM (for example, Keycloak or Dex): device grant, browser flow, phishing countermeasure. MCP OAuth and DPoP tests. Release 0.21: the unit tests with the IdP of the tests (`internal/oidctest`: discovery, ES256 keys, the code flow with PKCE, the device grant, the refresh grant); the VM test `oidc` with Keycloak (the IdP, the identity rules, a join file without a token, the enrollment with the loopback flow and a user of the first login, the lapse after a disable at the IdP through the refresher, the resume with a login). |
| 8 | Platform tests by tier (09). Phase 8a (plan 42): the VM tests `pkg-debian`, `pkg-ubuntu`, `pkg-fedora` and `pkg-alpine` (release 0.34); the check `desktop-files` (`desktop-file-validate`, `appstreamcli validate --pedantic` on the files of the package) and the release rule of the packages in `release-tool-rules` (release 0.35). Release 0.37 (plan 42 steps h and i): `pkg-server-debian`, `pkg-server-ubuntu`, `pkg-server-fedora` (the guest is the server node; the update, the removal, the purge and its guard of S-155, the move from `magrathea install -server`) and `pkg-edge` (Fedora); `nm-plugin` and `consent` (release 0.36 and 0.35). Release 0.40: `config` (plan 43 §11: the network document, a proposer of a CI host without an agent, managed scopes, break-glass, a conflict, the revocation). |
| 9 | External security review; long fuzz runs. |

## Integration harness (Phase 1 step 9f)

`nix/tests/netns-matrix.nix`: one VM, one bridge, a network namespace for the server node and for each agent
(laptop of the owner, `web1`, `web2`, `db1`), with real Nebula (`magrathea nebula`). Each device listens on
tcp/22, tcp/80 and tcp/5432. The test measures each pair and service (ICMP with `ping`, TCP with `nc -z`) and
compares the matrix with an expected matrix that the test writes from the policy by hand. Thus, the oracle does
not use the compiler. The test measures again (at most 4 times, 10 s apart) while the configuration goes to the
agents. Steps: a policy, a changed policy, a revoked device. A difference in either direction (missing access,
or access that the policy does not permit) fails the test.

## Installation without NixOS (Phase 1 step 10)

- `nix/tests/getting-started.nix` (release 0.14): the tutorial `doc/getting-started.md`, step by step, with three
  VMs and `magrathea install`: the network, the laptop of the owner, the credentials, a profile token in the mode
  `holding`, the approval with the verification code, a web service on `nas` that the empty policy denies and the
  policy then allows (in one direction only). Not tested: the overlay DNS of the systemd installation (the name
  `nas.home.internal` did not resolve with `-runtime` on NixOS: systemd-resolved did not get the link DNS).

- `nix/tests/plain-systemd.nix`: two VMs without the NixOS module. `magrathea install -runtime [-server]` installs
  from the binary; the test makes a network, joins a device, and checks that no process runs as root, that only
  Nebula has `CAP_NET_ADMIN`, and that a user of the CLI can not reach the Nebula control socket. `magrathea up`
  must refuse while the units run. Then a login as a user, a restart of the device, `uninstall` (the state stays;
  a new installation continues with it), `uninstall -purge`, and on the server node `-purge` with a wrong and the
  right network name.
- `nix/tests/up-mode.nix`: a server node (module) and a device without units. `magrathea up` joins (root reads the
  join file, the state belongs to the user), the processes have the privileges of 18, `status`, credentials and
  login use the state of `up` without options. `kill -9` of the agent (Nebula continues, `up` starts the agent
  again), `kill -9` of `up` (the agent stops, Nebula continues, the next `up` re-adopts it), `magrathea down` as
  the user and Ctrl-C (both stop, `mg0` is removed), and a second join is refused. F25 (plan 30): links of the
  user to a file of root (the pid files, the log, the join file) do not change or show the file, a forged
  `up.pid` with pid 1 is not signaled, and `magrathea down` as root stops `up`; `down -purge` as root removes the
  state and a link of the user in it, not the target of the link. The keeper of `up` sets the link DNS
  of `mg0` (systemd-resolved).

## The automatic backups (release 0.37, plan 44)

`nix/tests/backup-targets.nix`: a server node with an offline root, the owners alice (laptop) and bob (desktop); the
desktop is also the storage (versitygw with versioning and object lock, `services.webdav`, a test CA). The owner rule,
the waiting time with the notice and the cancel, break-glass, the uploads to the spool, S3 and WebDAV, a failed upload
(`connect`), the refusal of a second `admin backup run` in 10 minutes (S-150), the retry of the leader, `backup
verify` without and with the age key, a DELETE that leaves the version. The waiting time of 72 hours, three server
nodes with a new leader and the check of a second node are unit tests (`TestBackupWaiting`, `TestBackupScheduler`).

## Governance (release 0.2)

`nix/tests/governance.nix`: a server node with an offline root and two devices (Alice, the owner; Bob). Alice makes
Bob an admin (critical; with one admin, alone with a step-up) and invites him; Bob joins and logs in. A high change
of Alice becomes a proposal; Bob lists it, shows its review and approves it; it applies. Bob rejects the next
proposal. Alice approves a third one alone with the offline root key (break-glass); the node logs an alert. The
audit log has the events. Go tests: `TestRiskClasses`, `TestChangeSetV2`, `TestProposals`, `TestBreakGlass` (FSM),
`TestFourEyes`, `TestBreakGlassAPI` (API and client).

## MCP server (release 0.5)

`nix/tests/mcp.nix`: a small MCP client (Python, JSON-RPC lines on stdio) runs `magrathea mcp` as the owner: it
lists the tools, reads the devices, explains "laptop to db on tcp/22" (denied, then allowed with the policy line),
and proposes a policy and a join token. Nothing changes until the owner approves in the CLI; the second proposal
is a conflict and needs `change rebase`; the join text appears only in the CLI (`change approve`, `admin token
show`), never in an MCP answer; the token file has mode 0600. `magrathea mcp -local` works after the logout, and a
read tool without a session gives the hint `magrathea login`. Go tests: `TestReadTools`, `TestAnalyzeTools`,
`TestProposeTools`, `TestProposeJoinToken`, `TestLocal` (MCP), `TestExplain` (policy), `TestExplainReachability`
(server), `TestProposalWithoutApproval` (FSM), `TestProposeWithoutApproval`, `TestJoinTokenProposal`, `TestRebase`
(API), `TestApproveTokenProposal` (TUI).

## Overlay DNS (release 0.4)

`nix/tests/spike-resolved.nix` (spike 0.4a, plan 21): systemd-resolved with a link server on the Nebula interface,
the privilege of `resolvectl`, the state after a restart. `nix/tests/dns.nix`: a server node, the laptop of the
owner and a device of a profile, with systemd-resolved. The laptop resolves its own name and the node through
resolved; the stub refuses other names; the laptop resolves `db` only after a policy rule, and `db` does not see the
laptop; admin records A and CNAME on both devices; the names resolve without the server node and after a restart of
Nebula. Go tests: `TestDNSRecords` (FSM), `TestAdmits` (policy), `TestZoneView` (server), `TestParse` and
`TestStub` (zone), `TestKeeper` and `TestCheck` (resolved), `TestJoinAndLoop` (dns.json).

## TUI (release 0.3)

`nix/tests/tui.nix`: a server node and three devices. Alice (owner) and Bob (no role) run `magrathea tui` in
`tmux`; the test sends keys (`tmux send-keys`) and writes each screen (`tmux capture-pane`) into the log. Alice logs
in in the TUI. Bob sees only the view This device; he logs in in the TUI, adds a device (review, QR code, join file
with mode 0600). The phone joins with the file and waits as pending. Alice sees the badge, approves the phone in the
TUI (with the step-up if necessary), and edits the policy in `$EDITOR` (a script that adds a rule); the temporary
file is removed. `q` stops the TUI. Go tests: the models of `internal/tui` with a fake backend (screens as text),
`TestAddDeviceWithoutRole` (API), `TestRoles` (FSM, question 85), `TestQRRendering`.

## Upgrade tests

- `nix/tests/upgrade-v0.60.0.nix`: a server node, the owner's laptop and `web` start with the binary and the NixOS
  module of the tag v0.60.0 (the flake input `magrathea-v0_60_0`, with its own lock) and switch to the current
  release (a specialisation that replaces the module and the package, as `nixos-rebuild switch`). The order of
  plan 23: the server node first. Then the old agent of `web` renews with the new node, and a change of the old CLI
  reaches it. Then the devices switch: the new agent continues with the state of v0.60.0, and a policy change of
  the new CLI reaches `web`. Then the steps of the new release on the old network, if it has some (from
  v0.25.1 to 0.26: `admin node credential-roles`, ADR-0058; a network of 0.26 or later has the credential nodes
  from its start). Thus the test covers the data formats (`internal/store`, `proto/`, the FSM) and the
  feature gate between two releases. The network is in the warm-up of the mode certificate (plan 77 §4.5): the test
  compares the end of the warm-up before and after the upgrade. An upgrade with the mode certificate is not tested.
- The flake input is the tag of the public repository (`github:scm2342/magrathea/v0.60.0`; S-175: no SSH key, and
  Renovate can fetch it); the `narHash` of the lock pins it. After the push of the tag, `nix flake lock` locks it
  (also an agent: the fetch needs no key). Before the push, `nix flake lock --override-input magrathea-v0_60_0
  'git+file://<checkout>?ref=refs/tags/v0.60.0'` tests it with the local tag.
- At each release, the test of the last release replaces the test of the release before it (a step of
  `release/README.md`): a new flake input, a new file, and the old input and file go. The input
  `magrathea-v0_59_0` stays: `device-services` has a host with the agent of 0.59, the last release without the
  capability `device/service-identity-cert`. The rotation stopped after
  v0.17.0 and continued with v0.25.1 (a bug report of 2026-12-01), then v0.26.0, v0.27.0, v0.28.0, v0.29.0, v0.30.0,
  v0.32.0, v0.33.0, v0.33.2, v0.34.0, v0.35.1, v0.36.0, v0.37.0, v0.38.0, v0.39.0, v0.39.1, v0.39.2, v0.40.0, v0.40.1,
  v0.41.0, v0.42.0, v0.42.1, v0.43.0, v0.44.0 and v0.45.0 (v0.31.0 of the branch `release-0.31` is older than
  v0.32.0, v0.32.1 of the branch `release-0.32` is older than v0.33.0, v0.33.2 of the branch `release-0.33` is newer
  than v0.33.0, the last tag of `main`, and v0.35.1 of the branch `release-0.35` is newer than v0.35.0). A patch tag
  of a release branch is the last release when it is newer than the last tag of `main`.
- `internal/store` (release 0.50, S-403 of SR-2026-12-18): `TestReleasedMigrationsFrozen` compares the schema after
  the migrations of the last release with its frozen copy in `testdata/` (a released migration does not change), and
  `TestUpgradeFromLastRelease` migrates that schema to the current one. The release rotates the copies with the
  upgrade test (`release/README.md`).

## Resilience tests for one node (Phase 1 step 9h)

`nix/tests/resilience-single.nix`: four VMs with the NixOS module (server node with its lighthouse, the owner's
laptop, `web` with an outage budget of 2 minutes, `db` with the default). The rows of the matrix in 08 that apply
to one node:

| Row of 08 | Subtest |
|-----------|---------|
| Stop all Magrathea nodes for the time B. | The server node and its lighthouse stop for B, 55 s after a renewal of `web` (just before the earliest next renewal: the worst case). Each 10 s: the laptop reaches `web`, and `web` uses its operational certificate. After the restart, `web` renews. |
| Use `kill -9` on the agent. | `db`: Nebula keeps its PID and the tunnel; systemd starts the agent again; the next configuration is applied with a reload of the same Nebula process. |
| Restart a host that cannot connect to Magrathea. | `db` restarts while the server node does not run; Nebula starts from the last-known-good generation; the laptop reaches `db`. |
| Keep a laptop offline for longer than L. | `web` is offline until its operational certificate expired (the agent installed the bootstrap certificate). After the return, it renews through the bootstrap certificate; the laptop reaches it. |
| Set a clock error of ±30 minutes. | `db` +30 min: the tunnel continues, the agent warns, and a new configuration still arrives (clock correction of the signed requests, 16). |
| Send a configuration that stops reachability on a host. | `e2e-basic` "dead-man rollback" (step 9e). |
| Send a policy that blocks the Magrathea API. | policy: `TestProperties` (the compiler keeps the API port open for `mg:member` and `mg:bootstrap`). |

The rows with more than one node (partitions, loss of voters) come in Phase 3.

## Resilience tests for more than one node (release 0.6, step 0.6i1)

`nix/tests/cluster.nix`: five VMs with the NixOS module: `n1` (with an offline root), `n2` and `n3` (they join with
`magrathea-server-join` and `admin node add`, as in the README), the owner's laptop, and `web` (an outage budget of
3 minutes).

| Row of 08 | Subtest |
|-----------|---------|
| (A node is down.) | `n1` stops; `web` renews at `n2` or `n3` (the agent uses all nodes of the manifest, 23). |
| Partition the cluster 2/1. | `n3` is cut off from `n1` and `n2`: `n3` has no quorum; the majority accepts a change from the laptop; `web`, which reaches only `n3`, renews from the replica of `n3`; after the end of the partition, `n3` has the change. |
| (The CA of a node ends, ADR-0047.) | With `MAGRATHEA_TEST_CA_ROTATE_BEFORE` and `MAGRATHEA_TEST_CA_OVERLAP` (test options of `server run`, not for production), each node proposes a new CA at once; the laptop signs each with the root (`node rotate-ca`); `web` has six CAs in its bundle, and after the overlap of 2 minutes a certificate of a new CA. Without a root (the automatic signatures of the voters): `TestRotateCAVoters` in `internal/admin`. |
| (The keys of a node, F11c, ADR-0048.) | `node rotate-keys n3` asks for new keys; the laptop signs the proposed keys with the root; `n3` starts again with them, is a voter in Raft again, and the cluster accepts a change. Without a root: `TestRotateKeysVoters` in `internal/admin`. |
| Destroy 2 of 3 voters permanently. | `n2` and `n3` stop: no change is possible; `magrathea server recover` with the root key on `n1`; the laptop makes a change again; `n2` and `n3` are non-voters in the new manifest; `web` renews. |

Not yet in it: 5 nodes, an upgrade with mixed versions, and the scale tests for renewals.

## Routing (release 0.7)

`nix/tests/routing.nix`: a server node, the laptop of the owner, two gateways `gw` and `gw2` between the overlay and
a site network (VLAN 2, the web server `site`), and the exit node `exitn` between the overlay and an "internet"
(VLAN 3, the host `web` with a public test address and a private address). Subtests: the route with NAT (only the
port of the rule; the site sees the gateway); the block of new connections from the site, and
`-site-connections`; the removal of the route (forwarding off, the table gone); the exit node with `default-on`
(the internet through it, not its private network; the server API still); `magrathea exit use off` and on;
`required` with the kill switch (no fallback when the exit node stops); `default-on` without the kill switch (the
rules go and come back); two gateways with the reachability matrix, and the move of the flows when `gw` stops.

## Client settings (release 0.8)

`nix/tests/settings.nix`: a server node, the laptop of the owner with systemd-resolved, and the device `dns` with
dnsmasq on its overlay address. Subtests: a locked setting (applied; the user can not change it); an advanced
setting (MTU) only in the advanced mode, "custom settings" in the device list through the posture report, reset;
the DNS mode `full` for a group (the review warns without a policy rule; then the laptop resolves a name of
dnsmasq, and the overlay zone still); a lock removes the value of the user.

## The WireGuard bridge (release 0.50, plan 58)

`nix/tests/wireguard.nix`: a server node, the laptop of the owner, the bridge host `gw`, the NAS as a destination and
two clients with `wg-quick` (the peers phone and tablet). Subtests: the ranges, the gate, the bridge and the policy;
a peer with the key pair of the CLI and a peer whose key stays on the client; the phone reaches only the port of the
policy on the NAS; a peer does not reach another peer; the DNS of the bridge (the names that the peer reaches); the
reports of the handshakes; new keys of the bridge (the configuration is outdated, then works again); a revocation;
the server node as a bridge (the node routing on). The other cases of plan 58 §10 are unit tests (`policy`, `fsm`,
`wgbridge`, `wgconf`, `zone`), listed there. Release 0.55 (plan 68): a group with a confirmation limit of 1 hour (the
review counts the peers that end with the network access) and "Renew all my peers" (`wireguard renew -all`).

## The network access limit (release 0.55, plan 68)

The VM tests (plan 68 §7; a VM test can not wait one hour, so the end itself and the refusal after it are unit tests):

- `auto-restricted`: a group with `-confirm 1h`; `user idle` and `group list` show the limit; the operational
  certificate ends at the due time (the difference is at most some seconds: the signer adds the remaining time to its
  own clock); `magrathea status` shows "Access: Network access until …"; a login after limit/8 starts a new network
  access; `connection.end_session` and a disconnect: the mark, no operational certificate until the login, then the
  renewal at once.
- `wireguard`: the review of a group with `-confirm 1h` counts the peers; `wireguard renew -all` starts a new network
  access of each own peer with one step-up.
- `oidc`: a confirmation limit of 8 hours for a group of the IdP user; the loopback flow sends `max_age=14400` and no
  `prompt=login`; the device grant of Keycloak with `prompt=login` asks for the login again; the `auth_time` of
  Keycloak confirms the device; `admin idp list` has no line without `auth_time`.
- `nm-plugin`: `connection.end_session` and a disconnect in NetworkManager; the next connect fails ("login failed",
  the reason in the log of the plugin), the tray gives the notification, and after the login the tray activates the
  profile again.

The unit tests are in plan 68 §7. The load at the peak (`TestAccessLoadAtPeak` of `internal/server`, one node, the
test clock, 200 confirmations and 200 capped renewals of one device; 2026-12-26 on the development host): a
confirmation (one Raft command) about 10 to 12 ms, a capped renewal (a signature and an issue log entry) about 8 ms.
Thus 2000 logins at the start of the work day need about 25 s of one node in one hour, and 28000 renewals a day
about 4 minutes. The test does not include the password check (argon2id) of each login and the network.

## The mode certificate, `workload run` and the gatekeeper (release 0.60, plans 77 to 79)

- `nix/tests/lib/warm-up.nix`: a library for the VM tests of the mode certificate (plan 77 §4.5). The warm-up is about
  31 days and has no setting. The test starts the network 33 days in the past (`clock_back`); `end_warm_up` stops the
  units, sets the clocks forward in two steps (20 and 13 days) and starts the units again, as for hosts that were off.
  The tests `device-services`, `k8s-services`, `signed-identity` and `embed` use it. `device-services` also checks the
  mode `table` before the end of the warm-up.
- `nix/tests/embed.nix`, the part `workload run` (plan 78 §6): the minimal build runs the teapot of
  `doc/admin/workload-run.md` as a handler. The six points of the acceptance: the identity of the caller, a body of
  8 MiB that the handler does not read, the end after `-timeout` with the child, the limit of one caller, no secret in the
  handler, the stop (exit code 0) and the restart with the same key directory. Then the unit with `-handler-user` and
  the stop of a handler when the identity of its caller changes.
- `nix/tests/gatekeeper.nix`: the nine criteria of plan 79 §6, with one server node, the owner, a user with a laptop,
  and the host of the other system (`magrathea gatekeeper`, a raw client for a false signature, a webhook receiver). The
  clocks of all hosts go forward at most 12 hours at a time, so that the real hourly step and the real renewals run.
  Only unit tests: a false batch from a false node in the Raft log, the check of a result on a second server node, the
  statements of more than one voter, the limits of 72 hours and of the network, the expiry, and `ListPresence`.
- The fuzz targets `FuzzFromCert`, `FuzzIdentityOracle`, `FuzzGatekeeperBatch` and `FuzzVerifyProof`: the row Fuzz of
  "Test levels".

## The diagrams of the documentation (release 0.56, plan 69 §7)

- `TestMermaidRules` (`internal/userdocs`; in `go-test`, so also in the fast checks of GitHub Actions): the format
  rules of each Mermaid block of `doc/` and `README.md`. `TestMermaidRulesFindBadBlocks` is its negative test.
- `doc-diagrams` (in `check`, not in GitHub Actions: it needs Chromium): `mermaid-cli` 12.0.0 (Mermaid 12.0.0) with
  headless Chromium renders each block in the Nix sandbox; a failure names the file and the line. Its self-test: an
  unclosed block fails the extractor, a bad block must fail, a good block must render.
- The check proves the syntax for one version of Mermaid only. GitHub and each Forgejo host have their own version.
  Not tested: the drawn diagrams on GitHub, on a Forgejo host and on a phone, in the light and the dark mode (the
  owner; a row in "Tests outside check").

## Negative tests of ADR-0027 (Phase 1 step 9g)

Each item of ADR-0027 that Phase 1 implements has a test that shows the rejection. Items of later phases get
their tests in that phase.

| Item | Tests (package: test) |
|------|-----------------------|
| 1 Compromised node | fsm: `TestChangeSetRejections` (unknown key, wrong purpose, envelope signer, node key, node as author, approvals), `TestRoles`, `TestRecordIssuedCerts` and `TestRecordAuditEvents` (node is not the signer), `TestRotateDeviceKeys`; `FuzzApply`. The comparison of the issue logs of other nodes: Phase 3. |
| 2 Cluster manifest | manifest: `TestFingerprintAnchor`, `TestStrangerCannotSign`, `TestMajorityOfPreviousVoters`, `TestSequenceRules`, `FuzzAppend`; agent: `TestLoadRefusesChangedManifest`; joindesc: `TestVerify`, `TestVerifyWithRoot`. |
| 3 Revocation | server: `TestDeviceStates` (all certificates on the blocklist, the revoked device can not call the API), `TestRotateKeys` (old key epochs); policy: `TestProperties` (`pki.disconnect_invalid`); VM: `e2e-basic` "revoke", `netns-matrix` matrix 3. |
| 4 Limits for `mg:bootstrap` | server: `TestInactiveDeviceOnlyAgentService`, `TestDeviceStates` (no operational certificate); policy: `TestProperties` (`mg:bootstrap` only to the API port); CLI: `TestCLIFlow`. |
| 5 Signed requests | sign: `TestRequestRoundTripAndReplay`, `TestRequestRejections`, `TestBadSignatureDoesNotStoreNonce`, `TestHeaderParserStrict`, `FuzzParseRequestHeader`, `FuzzVerify`; server: `TestSignedRequests`, `TestOverlaySource`. |
| 6 Rate limits | ratelimit: all tests; server: `TestRateLimits`; admin: `TestCredentialsAndSessions` (login delay, TOTP replay, recovery code once). |
| 7 Enrollment | server: `TestEnrollRefused` (proof of possession, token, network, time); fsm: `TestEnrollRejections`, `TestEnrollApprovalModes`; joindesc: `TestVerify`; CLI: `TestCLIFlow` (quarantined device). Access requests, OIDC and device grants: Phase 2 and later. |
| 8 Staleness | server: `TestStaleNodeRefusesRenewal`; VM: `cluster` (partition 2/1: the minority renews only while its state is fresh). |
| 9 DNS | server: `TestZoneView` (a device knows only the names that it can reach); zone: `TestStub`; VM: `dns`. |
| 10 Routing | policy: `TestRouteRulesOnGateways` (a rule to a route does not admit a host to the gateway), `TestExitRules` (public ranges only, never the private networks of the exit node), `TestGatewayOutbound`; fsm: `TestRoutes`, `TestRouteRisk`, `TestRoutePolicyGate`, `TestExitNodes`; gateway: `TestScript`, `TestScriptExit`, `TestFullTunnel` (the mark rule last); VM: `routing` (the gateway refuses a host without a rule, the site block, the private network of the exit node). |
| 11 Change review | fsm: `TestChangeSetRejections` (stale base, approval of another base or hash). The effects in the approval: Phase 2. |
| 12 MCP OAuth | Phase 2 and later. |
| 13 Local frontends | admin: `TestAgentSocket` (operating-system user, known bodies only), `TestCredentialsAndSessions` (session of another operating-system user). |
| 14 Secrets | credential: `TestSeal`; fsm: `TestSetOwnCredentialNeedsStepUp`. |
| 16 The parity of the frontends (plan 55) | cmd/magrathea: `TestFrontendParity` (each command in the table of the frontends), `TestOnlyInTheCLI`; gui: `TestFrontendsTablePages`; tui: `TestFrontendsTableViews`; mcp: `TestFrontendsTableTools` (the named places exist), `TestGuardRails` (each operation type is classified, the guard rail of MCP). |
| 15 Recovery | fsm and admin: `TestRecoverCluster` (only with the offline root key); VM: `cluster` (2 of 3 voters lost, `server recover`). |

## Tests outside check (release 0.23.1, S-07)

A test on real hardware or with a real external service (a phone, an OS that is not NixOS, an IdP such as Entra ID
or Okta, a security key) goes into this table, with the date and the tag. The documentation says "tested" for such
a function only with a row here. The exit tests of Phases 1 to 6 ran on a real network and on phones, but before
this table there is no record of the phones, the OS versions and the IdPs.

| Date | Tag | Function | Device, OS or service | Result |
|------|-----|----------|-----------------------|--------|
| 2026-12-06 | `main` before v0.39.0 (cc2f0eb4) | macOS level A (plan 51): the check `go-test` for `aarch64-darwin` | The Mac of the owner (Apple silicon), through its remote builder | Passed (64 packages) |
| 2026-12-06 | `main` before v0.39.0 | macOS level B (plan 51): the installation as root, the join, the overlay network, the stub resolver | The Mac of the owner, macOS 27.2.1, Apple silicon (the report `.cache/darwin-test/level-b-20261206T194929Z.txt`) | Passed (run 6). This run is before the device keys as files (ADR-0081, 1fdfe3d5): level B did not run with the keys of v0.39.0 |
| 2026-12-07 | `main` before v0.39.0 | macOS level C (plan 51): the installation, the join through the tray, the credentials, the overlay network | The Mac of the owner, Apple silicon (by hand, with `darwin-level-c`) | Passed (the owner) |
| 2026-12-13 | v0.44.0 from the Homebrew tap, then `main` before v0.45.0 | macOS by hand (plan 51 step m): `brew install`, `sudo magrathea install`, the tray at once, the join by domain through the tray (IdP through the edge), the items of the tray, the login with the IdP in Safari | The Mac of the owner, Apple silicon | Passed after the fixes c17f2fca, e29ed892, 4a702071, e45ad85f, ed9b7f6d (the owner) |
| 2026-12-17 | `main` before v0.49.0 (1205160c; the code of aaa7bc42) | Windows level C (plan 52): the installation, the tray before and after the join, the join with the real network, the DPAPI keys, disconnect and connect through the tray, the notifications without and with the server nodes, "Forget network" through the tray, the autostart after a new sign-in | Windows 11 Pro (build 26300), amd64, the VM of `windows-level-c` on the desktop of the owner | Passed (the owner), except step 7: the owner typed a wrong name of a peer (`osborne1.home.internal`; the zone is `neuwerk.internal`, and the NRPT rule had this zone); the owner tested the names of the overlay by hand |
| 2026-12-17 | `main` before v0.49.0 (aaa7bc42, the status commit) | Windows level A (plan 52): the test binaries of the 75 Go packages in the VM, after the fixes of S-397 and of the nixpkgs update | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed |
| 2026-12-17 | `main` before v0.49.0 (aaa7bc42, the status commit) | Windows level B (plan 52): the same steps as the run of f79180bd, with the second user (S-402) | The same VM in a NixOS test (`windows-level-b`) | Passed |
| 2026-12-17 | `main` before v0.49.0 (aaa7bc42, the status commit) | OpenBSD level A and level B (plan 57): the Go packages in the VM (with `internal/hint` of S-397), a device and a server node | OpenBSD 8.0, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-17 | `main` before v0.49.0 (aaa7bc42, the status commit) | FreeBSD level A and level B (plan 57): the same as OpenBSD | FreeBSD 15.2, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-17 | `main` before v0.49.0 (f79180bd) | Windows level A (plan 52): the test binaries of the 75 Go packages in the VM, with `TestRestrictDACL`, `TestNoBrowserElevated`, `TestNodeOnly` and `TestClientWithoutElevation` (SR-2026-12-17) | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` (QEMU with KVM, TPM and Secure Boot; the image of `nix/windows/image.nix` from the ISO of the owner) | Passed |
| 2026-12-17 | `main` before v0.49.0 (f79180bd) | Windows, the run `services` (plan 52): the installation and an update, the services and their accounts, the folder rights, the agent pipe before the join, DPAPI, the autostart of the tray, Nebula of the service, the switch, a crash of the agent, the stop of the SCM, `uninstall -purge` | The same VM | Passed |
| 2026-12-17 | `main` before v0.49.0 (f79180bd) | Windows level B (plan 52): the join with a NixOS server node, the tunnel, the login of the owner, the device list (DPAPI), a second user refused after the join (S-402), the NRPT rule, disconnect and connect, an installation over the running one, `uninstall -purge` | The same VM in a NixOS test (`windows-level-b`) | Passed |
| 2026-12-16 | `main` before v0.48.0 (789371de) | OpenBSD level A (plan 57): the test binaries of the Go packages in the VM | OpenBSD 8.0, amd64, a VM of `check-bsd` (QEMU with KVM, the image of `nix/bsd/openbsd-image.nix`) | Passed |
| 2026-12-16 | `main` before v0.48.0 (789371de) | OpenBSD level B (plan 57): a device (rc.d, the join, the overlay network, DNS with unbound, a gateway with the pf hook and the base rules) and a server node (`server join`, the signer, the uninstall question) | OpenBSD 8.0, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-16 | `main` before v0.48.0 (789371de) | FreeBSD level A (plan 57): the test binaries of the Go packages in the VM | FreeBSD 15.2, amd64, a VM of `check-bsd` (the image of `nix/bsd/freebsd-image.nix`) | Passed |
| 2026-12-16 | `main` before v0.48.0 (789371de) | FreeBSD level B (plan 57): the same steps as OpenBSD level B | FreeBSD 15.2, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-02 | v0.27.0 | An exit node on the Android app, with and without `dns.servers` for the group of the offer (the DNS mode `split`) | An Android phone of the owner (the model and the Android version are not recorded; the record is from the commit 043b99b, added in SR-2026-12-02, S-44) | Without `dns.servers`: the exit node operated (`http://1.1.1.1` answered), the names did not resolve; with `dns.servers 1.1.1.1,9.9.9.9`: they resolved |
| 2026-12-19 | `main` before v0.50.0 (092c45fc, the code of 01dfe945) | OpenBSD level A and level B (plan 57): the Go packages in the VM, a device and a server node | OpenBSD 8.0, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-19 | `main` before v0.50.0 (092c45fc, the code of 01dfe945) | FreeBSD level A and level B (plan 57): the same as OpenBSD | FreeBSD 15.2, amd64, VMs of `check-bsd` with a NixOS server node | Passed. The run on 46fcafca failed: the BSD server node stopped, because the ratchet of the gate recorded the capability `device/wireguard-bridge` of the Linux nodes (fixed in 092c45fc) |
| 2026-12-19 | `main` before v0.50.0 (01dfe945) | Windows level A (plan 52): the test binaries of the 77 Go packages in the VM | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed. The run on 1504ddbf failed in `TestKeys` of `internal/wgbridge` (a Unix mode on Windows; the test fixed in 01dfe945) |
| 2026-12-19 | `main` before v0.50.0 (1504ddbf, the code of 01dfe945 without the test fix) | Windows level B (plan 52): the join with a NixOS server node, the tunnel, the login, the NRPT rule, disconnect and connect, `uninstall -purge` | The same VM in a NixOS test (`windows-level-b`) | Passed |

| 2026-12-19 | `main` before 0.51 (a125c8a1 and the commit of plan 59 step e) | `vm-test k8s-https` (plan 59 §11.1): the recipe of `doc/admin/https.md`; a device reaches a route with the root; a certificate outside the limits of the intermediate is refused | k3s in a NixOS VM test, cert-manager 1.22.0, Envoy Gateway 1.10.1, curl with OpenSSL | Passed |
| 2026-12-19 | `main` before 0.51 (plan 61 step e) | `device-services` with use 3: a group offer, `own` (the desk of the user reaches the service, another device does not), the refusals of the offer, the status line, the device list, stop and start, the pre-approval, the stop at a disconnect | NixOS VM test with 5 VMs | Passed (the third run; the first two found the status line of root and a wrong name in the test) |
| 2026-12-19 | `main` before 0.51 (the round SR-2026-12-19, 437bf05a and ddf5204a) | `device-services` again (no default backend, S-432; the proxies do not see the sockets, S-437) and `vm-test k8s-https` again (the intermediate signs no certificate for an IP address, S-440) | NixOS VM tests; k3s, cert-manager 1.22.0, Envoy Gateway 1.10.1 | Passed (the first run of `device-services` found a race of the test at the start of the unit) |
| 2026-12-20 | `main` before v0.51.0 (68e13d78, the code of fb171cf1) | OpenBSD level A and level B (plan 57): the Go packages in the VM, a device and a server node | OpenBSD 8.0, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-20 | `main` before v0.51.0 (68e13d78, the code of fb171cf1) | FreeBSD level A and level B (plan 57): the same as OpenBSD | FreeBSD 15.2, amd64, VMs of `check-bsd` with a NixOS server node | Passed |
| 2026-12-20 | `main` before v0.51.0 (68e13d78, the code of fb171cf1) | Windows level A (plan 52): the test binaries of the 81 Go packages in the VM | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed |
| 2026-12-20 | `main` before v0.51.0 (68e13d78, the code of fb171cf1) | Windows level B (plan 52): the join with a NixOS server node, the tunnel, the login, the NRPT rule, disconnect and connect, `uninstall -purge` | The same VM in a NixOS test (`windows-level-b`) | Passed |
| 2026-12-20 | `main` before v0.51.0 (68e13d78, the code of fb171cf1) | `vm-test k8s-https` (plan 59 §11.1): the pinned images of cert-manager and Envoy Gateway, the recipe of `doc/admin/https.md` | k3s in a NixOS VM | Passed |
| 2026-12-22 | `main` before 0.52 (the round SR-2026-12-22, b347f0c4) | `device-services` (plan 64: the identity of the caller on a unix socket backend, the recipe of a socket of systemd, S-474), `debug-mode` and `consent` (the debug grant of the version 2, S-467) | NixOS VM tests | Passed |
| 2026-12-22 | `main` before 0.52 (b347f0c4) | OpenBSD and FreeBSD level A and level B (plan 57): a device and a server node | OpenBSD 8.0 and FreeBSD 15.2, amd64, VMs of `check-bsd` with NixOS server nodes | Passed (`bsd-level-b-server-openbsd` failed once in "the loss of n1": the BSD did not report the revision of n2 in 120 s; the second run passed) |
| 2026-12-22 | `main` before 0.52 (1084a20f) | macOS level A (plan 51): the check `go-test` for `aarch64-darwin` | The Mac of the owner (Apple silicon), through its remote builder | Passed (88 packages; the first runs found 4 tests: b5d5e9ec, ee0622ba, 1084a20f) |
| 2026-12-22 | `main` before 0.52 (97ad757a) | Windows level A (plan 52): the test binaries of the Go packages in the VM | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed (the first run found 2 tests of Unix behavior: 97ad757a) |
| 2026-12-22 | `main` before 0.52 (0f26d323) | Windows level B (plan 52): the join, the tunnel, the login, the NRPT rule, disconnect and connect, `uninstall -purge` | The same VM in a NixOS test (`windows-level-b`) | Passed |
| 2026-12-23 | `main` (ced419c7) and `release-0.52` | `android-emulator` (S-485): the underlay of the app is not the own VPN | The Android emulator in a NixOS VM | Failed with the old callback (tun0, vpn: true: the cause confirmed); passed with the fix (wlan0) |
| 2026-12-23 | `main` before 0.53 (4789d4b1) | OpenBSD and FreeBSD level A and level B (plan 57): a device and a server node | OpenBSD 8.0 and FreeBSD 15.2, amd64, VMs of `check-bsd` with NixOS server nodes | Passed (be8869b1 changes only the writes of two files: a retry on Windows) |
| 2026-12-24 | `main` before 0.53 (be8869b1) | Windows level A (plan 52): the test binaries of the Go packages in the VM | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed (88 packages; the first run on 4789d4b1 found a lost write of `connects.json` while a reader had it open: be8869b1) |
| 2026-12-24 | `main` before 0.53 (be8869b1) | Windows level B (plan 52): the join, the tunnel, the login, the NRPT rule, disconnect and connect, `uninstall -purge` | The same VM in a NixOS test (`windows-level-b`) | Passed |
| 2026-12-24 | `main` before 0.53 (be8869b1) | `vm-test k8s-https` (plan 59 §11.1): the pinned images of cert-manager and Envoy Gateway, the recipe of `doc/admin/https.md` | k3s in a NixOS VM | Passed |
| 2026-12-24 | `main` before 0.53 (ed723081) | macOS level A (plan 51): the check `go-test` for `aarch64-darwin` | The Mac of the owner (Apple silicon), through its remote builder (an SSH tunnel through a jump host: `--builders "ssh-ng://nixbuilder@localhost:2222 …"`) | Passed (all packages; the tests took 17 min 50 s) |
| 2026-12-26 | `main` before 0.55 (838fdf4d…b4085a9f) | OpenBSD and FreeBSD level A and level B (plan 57): a device and a server node | OpenBSD 8.0 and FreeBSD 15.2, amd64, VMs of `check-bsd` with NixOS server nodes | Passed, except two OpenBSD level B tests that failed under load (the timeout of the ssh banner; a Raft election during the step-up); both passed alone |
| 2026-12-26 | `main` before 0.55 (322ae0c9) | Windows level A (plan 52): the test binaries of the Go packages in the VM | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed (94 packages; the first run on b4085a9f found two failures: 61723845, d8f12376) |
| 2026-12-26 | `main` before 0.55 (322ae0c9) | Windows level B (plan 52): the service, the join and a tunnel | Windows 11 Pro (build 26300), amd64, a VM of `check-windows` | Passed |
| 2026-12-26 | `main` before 0.55 (3df317c0, 0b50f70b) | The full `check` through `check-remote` (nixda, twice the EC2 machines) | NixOS VM tests, the Android emulator | Run 1: 40 min, 1825 builds, failed in `wireguard` (the old text "of 1 users"; fix 0b50f70b). Run 2: 75 min, failed in `android-emulator` (the swipe outside the screen of 320 × 640; fixed). Both tests passed alone after the fix |
| 2026-12-26 | `main` 0.55 (43444abe, the tag v0.55.0) | `check-darwin` and the full `check` through `check-remote` (nixda) | The Mac of the owner (aarch64-darwin); NixOS VM tests | `check-darwin` passed after the fix 43444abe (the first run: all packages ok, then the C library, which builds only on Linux). Run 3 on 64a8ccfe passed; run 4 on 43444abe: 1502 builds passed, `go-test` failed once in `internal/agent` `TestKeyRotation` under load (the error of the overlay address hid the error of the underlay address) and passed alone |
| 2026-12-26 | `main` 0.56 (470faab3) | the full `check` through `check-remote` (nixda), `check-bsd`, `check-windows`, `windows-level-b` | NixOS VM tests; OpenBSD and FreeBSD VMs; the Windows VM | 5 runs of `check-remote`. Run 1 (1b8d34d1) passed. Run 2: `fuzz` found S-588 (`FuzzParse` of `internal/cacert`, fixed 9c04137f). Run 3: the VM test `gui` failed in its driver (Chromium 159 reports a replaced node as a general error; fixed f4d11873). Run 4: `nm-plugin` failed in its timing (two logins in 30 seconds, S-548; fixed 470faab3). Run 5 (470faab3) passed: 96 checks. `check-bsd`: `bsd-level-b-server-openbsd` failed under load (four BSD VMs at once: "No server node answered" at `node add`) and passed alone, then all parts passed (a8783d83 and later). `check-windows` failed at `TestServerDirBeforeSubcommand` (Windows is not a server node; fixed 1a8c66c2), then passed on 1a8c66c2; `windows-level-b` passed. `check-darwin`: the owner |
| 2026-12-26 | `main` before 0.56 | The drawn diagrams of `doc/` (Mermaid; plan 69 §7): GitHub, a Forgejo host and a phone, in the light and the dark mode | GitHub, Forgejo, a phone | Not tested (the owner) |
| 2026-12-28 | `main` 0.57 (4aa798a6 to dbe2146c) | the full `check` through `check-remote` (nixda), `check-bsd`, `check-windows`, `windows-level-b`, `vm-test k8s-https`, `check-darwin` | NixOS VM tests; OpenBSD and FreeBSD VMs; the Windows VM; the Mac of the owner | `check-remote` run 1 (b5e2ea62): `TestLogRotation` failed under load (3eddc6c9). Run 2: the new test of S-619 did not know the slow VM tests (4aa798a6). Run 3 on 4aa798a6 passed: 98 checks. After it, only a test and its input changed (893c082e, dbe2146c): `go-test`, `golangci-lint` and `release-tool-rules` passed on dbe2146c. BSD: all six parts passed one after the other; before, `bsdLevelB.openbsd` lost its VM next to a second large test. `windows-level-b` passed; `check-windows` failed at `TestIdentityChain` (Unix modes), then passed on 893c082e. `check-darwin` failed at the test of S-619 (the Mac has no VM tests), then passed on dbe2146c. `k8s-https` passed on dbe2146c |
| 2026-12-28 | `main` 0.57 (4a92c32f) | S-620 on a phone: the app stops the VPN when Nebula does not start with a new TUN | A phone | Not tested; the core has a unit test, and `android-emulator` builds and starts the app without this failure |
| 2026-12-30 | `main` 0.59 (38b3a598 to 5771f321) | the full `check` through `check-remote` (nixda), `check-bsd`, `check-windows`, `check-darwin` | NixOS VM tests; OpenBSD and FreeBSD VMs; the Windows VM; the Mac of the owner | `check-remote` run 1 (51ee800a): only `pkg-server-fedora` failed (the Fedora image did not answer SSH in 600 s, before the test of Magrathea); it passed alone. `check-windows` found two bugs of the capture on Windows: the crash repair renamed an open file (f4351871), and the stream file of Nebula got zero bytes after the size limit (bf2e803d); then it passed on bf2e803d and on 5771f321. FreeBSD level A failed two times in `TestAccessLoadAtPeak`: two logins in the same millisecond were one entry, a replay for the state machine (1cf697e3; the harness now prints 60 lines of a failure, 5771f321). On 5771f321: `check-remote` run 2, `check-bsd` (all six parts), `check-windows` and `check-darwin` passed. Not tested: the capture screen of the Android app (the APK builds) |
| 2027-01-02 | `main` 0.60 (8c5de314 to a4339b83) | the full `check` through `check-remote` (nixda), `check-bsd`, `check-windows`, `windows-level-b`, `vm-test k8s-https`, `check-darwin` | NixOS VM tests; OpenBSD and FreeBSD VMs; the Windows VM; the Mac of the owner | `check-remote` on 8c5de314 found a bug in the palette of the TUI: `group create` opened `admin gatekeeper create` (b32acf99). The run on cdf1607b failed in `upgrade-v0_59_0`: the test waited for the old text of the line `Identity:` (a4339b83). On a4339b83 all 104 checks passed. `bsdLevelBServer.openbsd` failed on 325aea37: an older version report of a node replaced a newer one (cdf1607b); it passed on cdf1607b. On cdf1607b also passed: level B of FreeBSD (the device and the server node) and `k8s-https`. Before the fix cdf1607b (a lock in the server, for all platforms the same), and not run again: level A of OpenBSD and FreeBSD, level B of the device on OpenBSD, `check-windows` and `check-darwin` on 325aea37, `windows-level-b` on 8568cd60. Before, `check-darwin` and `check-windows` failed in tests that assumed Linux (8568cd60, 325aea37). After a4339b83: the SELinux step of `pkg-server-fedora` and `pkg-edge` did not read the audit log (an empty result was a pass); corrected, both tests passed without a denial |
Open for release 0.35 (plan 46 §5.3; the owner, on a phone): the web GUI in the app: the open, the warning, the login
with the password and the TOTP code, a change with a step-up and a change that becomes a proposal; the layout in
portrait and landscape, the keyboard over the forms, the dark mode; a download of a join file and of a backup through
the file picker, and "Cancel" there; 5 minutes in the background, then "The web GUI stopped" and "Open again"; no
screenshot and a blank image in the recent apps; an app with network access (for example Termux with `curl`) gets
HTTP 404 from the port; a link to another site opens the browser. Each result gets a row in the table above.

## Runs of the long tests (release 0.31, E-04 of SR-2026-12-02)

The owner runs `fuzz-long` and `vm-test chaos` every few releases, and before a release that changes the state machine,
the enrollment or the signer (`release/README.md`, step 1). Each run gets a row here, also a failed one. From release
1.0.0 on, `release sign` refuses a tag when this table in the tag has no passed run of `fuzz-long` and no passed run of
`vm-test chaos` (the column "Result" starts with `passed`), each for its release or for one of the two minor releases
before it (for `v1.2.0`: `v1.0.*`, `v1.1.*` or `v1.2.*`; S-65, the check `release-tool-rules`). Before 1.0 the runs
are optional: `release sign` only warns (question 297). The column "Version" is the release that the tested commit
becomes (with the `v`, for example `v0.32.1`).

| Date | Version | Commit | Test | Duration | Result |
|------|---------|--------|------|----------|--------|

## Records

- The commit message says which tests ran for the change (line `Tested: …`).
- A bug fix includes a test that fails without the fix.
- The fuzz corpus is in the repository. Until the move to GitHub, "CI" means `check` on the developer machine
  before each push (ADR-0034). `install-hooks` makes this automatic.

# third_party

Patches of other projects that Magrathea builds with changes (ADR-0040). The repository has only the patches, not
the code of the other projects.

| Path | Content |
|------|---------|
| `patches/nebula/` | The Magrathea patches of Nebula 1.12.0 (`github.com/slackhq/nebula`), in the sequence of their numbers (`patch -p1`). |
| `nebula` | Not in git: a link to the patched source (or, without Nix, a patched copy). `go.mod` replaces Nebula with it. |
| `raft-pipeline-deadlock.md` | A bug of `github.com/hashicorp/raft` v1.8.0 without a patch: Magrathea turns the pipeline of the replication off. Upstream: hashicorp/raft#612; the fix hashicorp/raft#739 is open. |

## How the patched Nebula gets built

- `nix/nebula.nix`: `src` is the upstream release (`passthru.upstream`, `fetchFromGitHub` with a hash) with the
  patches applied (`applyPatches`). The `nebula` and `nebula-cert` binaries come from it.
- `go.mod` has `replace github.com/slackhq/nebula => ./third_party/nebula`. The link `third_party/nebula` points to
  `nebula.src`:
  - the devshell makes the link at each start (`nix/link-nebula.sh`): it replaces a copy that `android/build-core.sh`
    made (the file `.magrathea-copy` in it), and warns about another folder with this name;
  - the Nix builds of `magrathea` and of the Android core make it in their build directory;
  - `android/build-core.sh` (the build without Nix) downloads the module, compares its hash with
    `third_party/nebula.sum` (the module hash of the release; `go mod tidy` removes the lines of a replaced module
    from `go.sum`), and applies the patches.
- A Go build without the link fails ("replacement directory … does not exist"). Thus, no build uses Nebula without
  the patches by accident.

## Patches of Nebula

| Patch | Problem | Upstream |
|-------|---------|----------|
| `0001-conntrack-denied.patch` | A firewall reload that removes the rule of a running flow does not stop the flow, when the first packet of the flow after the reload goes in the other direction (for example the reply, or data of a TCP server). Upstream deletes the conntrack entry that fails the new rules; the packet of the other direction then makes a new entry from the rules of its own direction (often the outbound rule `any`). The patch keeps the entry and marks it denied: the packets of the flow in both directions are dropped until the entry expires or a later rule set allows the flow again. Tests: `conntrack_denied_test.go` (in the patch), the VM tests `spike-pki-reload` and `embedded-pki-reload` (H2, H2b). | Pull request [slackhq/nebula#2132](https://github.com/slackhq/nebula/pull/2132), open (the owner, 2026-12-13; question 130). |
| `0002-handshake-tries.patch` | The log lines of a completed and of a timed-out handshake do not have the number of tries. Magrathea measures each new tunnel from these lines (plan 65 §2): the time (`durationNs`), the path and the tries. The patch adds the field `tries`. Tests: `TestHandshakeTimedOutTries` in the patch (the line of a timed-out handshake; it fails on the upstream release, the check `nebula-patches-needed`), `internal/connstat` (the lines), the VM test of plan 65 §10 (a real handshake). | Not reported (a field for a log line). |
| `0003-accepted-keepalive.patch` | The user-space stack (`service`) turns TCP keepalive on for an accepted connection, but with the default of gVisor: the first probe after 2 hours. The conntrack entry of an idle flow ends after `firewall.conntrack.tcp_timeout` (default 12 minutes), so the next packet of an idle connection to a proxy or to an instance of a workload class (plan 73 DR-8) is dropped. The patch sets the first probe after 5 minutes and the interval to 75 seconds. Tests: `TestAcceptedKeepalive` (in the patch; it reads the option of the endpoint of the stack, and fails on the upstream release), the VM test `embed` (an idle connection of 60 seconds; not longer than `tcp_timeout`, refer to plan 73 §15). | Not reported (a default of an embedded stack). |
| `0004-conntrack-peer-certificate.patch` | A handshake with a new certificate of the peer does not stop a running flow. Upstream checks a conntrack entry again only after a reload of the rules; the rules did not change, so the flow continues in the new tunnel when the peer lost the group that the rule needs (for example, a device with only `mg:restricted`). New connections were refused already. The patch keeps the fingerprint of the certificate of the peer in the entry, and checks the entry again when it changes; an entry that fails is denied as in patch 0001. Tests: `conntrack_peercert_test.go` (in the patch), the VM test `gatekeeper` (criterion 1). | Pull request [slackhq/nebula#2174](https://github.com/slackhq/nebula/pull/2174), open, on top of #2132 (the owner, 2027-01-02; question 674). |

## Check

The check `nebula-patches` (`nix/checks.nix`) builds the patched source (the patches must apply to the release) and
runs the conntrack and firewall tests of Nebula.

The check `nebula-patches-needed` (F46 of plan 30) applies only the tests of each patch to the unpatched upstream
release. The tests must compile there, and for each patch at least one of its tests must fail there (some tests of
a patch guard behavior that must not change, and pass on upstream too). When a new Nebula release fixes the bug,
each test of the patch passes, and this check fails with the name of the patch: remove the patch.

The check `vendor-nebula-patched` compares each Go file of the vendored Nebula (the vendor directory of the build)
with the patched source. The vendor directory is a fixed-output derivation: when a patch changes and `vendorHash`
stays, a store that has the old output uses it, and the binaries do not have the change. Then run
`update-vendor-hash`.

## Change a patch, or upgrade Nebula

1. Copy the upstream release into a writable directory: `cp -r $(nix build --print-out-paths .#nebula.upstream) x`
   and `chmod -R u+w x`.
2. Apply the patches, change the code, and write the patch again with `diff -ruN` (paths `a/` and `b/`).
3. For an upgrade, change the version and the hash in `nix/nebula.nix`, the version in `go.mod` and in
   `android/build-core.sh`, and the module hash in `nebula.sum` (`go mod download -json
   github.com/slackhq/nebula@<version>`, the field `Sum`).
4. Run `update-vendor-hash`, the check `nebula-patches`, then `check`. The hash of `mobileModules` in
   `nix/android.nix` can change too.
5. Remove a patch when upstream has the fix.

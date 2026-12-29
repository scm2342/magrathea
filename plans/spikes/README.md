# Phase 0 spikes

Each spike answers one question about Nebula or about the platforms before we build on it (plan 05, Phase 0).
Use `template.md`. Where possible, a spike is a NixOS VM test in `nix/tests/`, so that it can run again after a
Nebula upgrade (ADR-0032).

Release 0.46 removed the code of the spikes from `spikes/` (question 456: old Go modules that the OSV scan of the
repository reported). `spikes/readopt` stays, because the VM test `spike-readopt` of `check` uses it, and
`spikes/catrust` (the spike ca-trust; a module without dependencies) stays for the next platform. The VM
tests of the spikes in `nix/tests/` stay. The reports below keep the paths and the commands of the code: that code is
in the git history (the tag `v0.45.0`), with `spike-android-emulator` in `nix/android.nix` and the VM test
`spike-nm-plugin`.

## Pinned versions

| Component | Version | Where |
|-----------|---------|-------|
| Nebula | 1.12.0 (2026-10-29), with the patches in `third_party/patches/nebula` (ADR-0040) | `nix/nebula.nix`, `go.mod`, `go.sum`, `android/build-core.sh` |
| Go | 1.27.5 (`goMagrathea`: nixos-26.11 has 1.27.4; Nebula 1.12 needs 1.27.3 or later) | `nix/go.nix`, `nix/packages.nix`, `nix/devshells.nix`, `go.mod` |
| nixpkgs | `nixos-26.11` | `flake.nix`, `flake.lock` |

nixpkgs 26.11 has Nebula 1.12.0 without the patches of Magrathea. Thus, the flake builds Nebula itself, from the
upstream release with the patches in `third_party/patches/nebula`. To upgrade Nebula, follow `third_party/README.md`,
then run all spikes again.

## Run

```
nix develop                      # devshell: Go, gopls, golangci-lint, nebula, nebula-cert
vm-test netns-smoke              # one VM test (or: nix build -L .#checks.x86_64-linux.netns-smoke)
check                            # all checks (nix flake check -L)
install-hooks                    # optional: run check before each git push (ADR-0034)
nix build .#spike-readopt        # throwaway spike programs (spikes/, nix/spikes.nix)
```

## Spikes

| Spike | Question | Status | Test |
|-------|----------|--------|------|
| smoke | Do namespaces, TUN and Nebula operate in the test VM? | **done** (2026-11-22) | `netns-smoke` |
| hot-reload | Reload of `pki.cert`, `pki.ca` and the firewall without loss of other tunnels? | **done**: no loss, also embedded; a conntrack flaw of Nebula, patched (ADR-0040; [report](pki-reload.md)) | `spike-pki-reload`, `embedded-pki-reload` |
| multi-ca | Do hosts from CA_A and CA_B communicate? Does a removal of CA_B close its tunnels (`disconnect_invalid`)? | **done**: yes ([report](pki-reload.md)) | `spike-pki-reload` |
| two-certs | Bootstrap and operational certificate with the same key and IP: change during operation (ADR-0007) | **done**: feasible ([report](two-certs.md)) | `spike-two-certs` |
| v1-v2 | Mixed v1 and v2 certificates; default version | **done**: v2 only ([report](v1-v2.md)) | `spike-v1v2` |
| gomobile | Minimal Nebula core for Android through gomobile; the emulator in Nix | **done** (2026-11-27): operates ([report](gomobile.md)) | `spike-android-emulator` |
| re-adopt | Re-adopt a running `magrathea nebula` child process after an agent restart (ADR-0009) | **done**: feasible; two systemd units ([report](re-adopt.md)) | `spike-readopt` |
| gateway | `unsafe_routes` with `local_cidr` rules; more than one gateway for each route | **done**: operates ([report](routing.md)) | `spike-routing` |
| resolved | Per-link DNS of systemd-resolved on the Nebula interface; which privilege sets it (plan 21) | **done**: works; needs root or polkit ([report](resolved.md)) | `spike-resolved` |
| nm-plugin | A NetworkManager VPN plugin without an IP configuration on the TUN; the state when the agent switches alone (plan 42 §3.2) | **done** (2026-12-04): feasible with an external gateway `127.0.0.1`; the agent keeps the profile equal to its state ([report](nm-plugin.md)) | `spike-nm-plugin` |
| raftcluster | Raft between nodes over mutual TLS on the API port (ALPN), partitions, recovery, snapshot (plan 23) | **done**: works ([report](raftcluster.md)) | `spikes/raftcluster` (go test) |
| exit-node | Exit node on Linux and Android without routing loops | **done**: Linux ([report](routing.md)); Android with `addDisallowedApplication` ([report](exit-node-android.md)) | `spike-routing`, `spike-android-emulator` |
| cross | Static builds without cgo for all targets | **done**: agent everywhere ([report](cross-sqlite.md)) | `spikes/xbuild/matrix.sh` |
| sqlite | Platforms of `modernc.org/sqlite` and `raft-boltdb` for `magrathea server` | **done**: use raft-wal; no server on mips, NetBSD arm64 ([report](cross-sqlite.md)) | `spikes/xbuild` |
| mcp-tls | Do MCP clients accept Streamable HTTP with a certificate that browsers do not trust? | open | |
| intent-url | "Continue in app" intent URL in the main Android browsers | open | |
| keys | X25519 Nebula key and a separate signing key in the keystores (Android Keystore, TPM) | **Android done** (2026-11-27): compatible with `internal/sign` ([report](keys.md)); TPM open | `spike-android-emulator` |
| cel (S7-4) | CEL for the identity rules: type check, a missing claim, determinism, cost limit, size; the groups in a Nebula certificate (plan 32) | **done** (2026-11-30): usable; maps are not deterministic, +6.7 MB, a limit by the size of the certificate ([report](cel.md)) | manual, `spikes/cel` |
| keycloak (S7-3) | Keycloak as the IdP: loopback, device grant, refresh, rotation, logout, disable, back-channel logout (plan 32) | **done** (2026-11-30): all flows; PKCE also in the device request; an offline token is valid again after an enable ([report](keycloak.md)) | `spike-keycloak` (not in `check`) |
| bsd-vm (plan 57 b) | OpenBSD and FreeBSD VMs without a person, level A, Nebula with TUN and routes (ADR-0087) | **part 1 done** (2026-12-15): OpenBSD autoinstall over HTTP, the FreeBSD cloud-init image, level A operates (5 failures: the peer credentials of step c), Nebula on OpenBSD; part 2 (Nix sandbox, level B) open ([report](bsd-vm.md)) | manual |
| windows-vm (plan 52 b) | Windows 11 from the ISO of the owner without a person and without a network, a run with SSH, Nebula with wintun (ADR-0082) | **done** (2026-12-17): in the Nix sandbox 671 to 686 s, 12 GB, with three workarounds of QEMU (a cold boot for each boot of Setup, a monitor command each 5 s, only the performance cores); TPM 2.0 (CRB) and Secure Boot; SSH after about 40 s; a ping through wintun; level A passes ([report](windows-vm.md)) | `nix/windows/` |
| dark-service (plan 73 a) | A user-space Nebula that only listens, in a C program without root (`c-shared`); the silence; the size; the stop of a flow without outbound rules; the socket pair | **done** (2026-12-28): feasible without capabilities; silent only with `send_recv_error: never`; 19 MiB stripped; the flow stops without patch 0001; the socket pair costs nothing ([report](dark-service.md)) | `spikes/darkservice` (go test; removed after step e, in the git history) |
| windows-peer (plan 52 c) | Can the agent as a virtual service account find the SID and the elevation of a peer of its socket? | **done** (2026-12-17): not through AF_UNIX (`OpenProcess` is refused); a named pipe with `ImpersonateNamedPipeClient` gives both; the DACL of a socket file controls the connect ([report](windows-peer.md)) | `nix/windows/winpeer.nix` |
| wireguard-bridge (IDEA-0050) | Can a standard WireGuard client reach the overlay through a bridge, with a control for each peer on the bridge and on the destination, without a patch of Nebula? | **done** (2026-12-18): yes; the pool must be outside the overlay network; the rules of the bridge need `local_cidr`; the destination needs `cidr` rules, not the group of the bridge ([report](wireguard-bridge.md)) | `spike-wireguard` (not in `check`) |
| ca-trust (plan 60 a) | Which platforms enforce the limits of a root CA (names of the zone, addresses of the overlay, `serverAuth` only) in the trust store of a user? | **done** (2026-12-19): Linux, Windows and macOS yes; Android no (no "save"); GnuTLS and Windows refuse a common name of free text; Schannel does not match IP addresses; macOS needs the trust setting "SSL" only; the check by hand on the Mac is not done (no tests by hand for a release) ([report](ca-trust.md)) | `spike-ca-trust`, `spike-ca-trust-darwin`, `windowsTests.runs.catrust`, `spikeCaTrustAndroid` (not in `check`) |
| envoy-gateway (plan 66 f) | Can a recipe with Envoy Gateway give the verified identity of the caller to an HTTP backend, with all conditions of plan 66 §8? | **done** (2026-12-25): no recipe; the API of Envoy Gateway 1.10.1 has no TLVs of the PROXY protocol and only HTTP filters (one check for each request, the address of the header); a recipe with `EnvoyPatchPolicy` is outside the API and needs a new scope of the permission; the identity ends at the gateway ([report](envoy-gateway-identity.md)) | manual |

## Findings so far

- **smoke** (2026-11-22): Two network namespaces with a veth pair and Nebula 1.12.0 in each namespace operate in
  one VM. The overlay ping succeeds after one handshake. The test script takes approximately 18 seconds.
  - `nebula-cert` 1.12 makes **v2 certificates by default** (`certVersion=2`). Input for the spike v1-v2.
  - Nebula 1.12 has a **local control socket** (subsystem `localapi`, default `/var/run/nebula/ctl.sock`). This
    is a candidate for the interface between the agent and the Nebula child process (ADR-0009). Input for the
    spikes hot-reload and re-adopt. Two instances on one host need different socket paths.
  - `nebula-cert sign` uses `-networks` (`-ip` still exists).

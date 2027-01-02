# 80. A Go package for an instance of a workload class

Status: planned for release 0.61 (the owner, 2027-01-02). No implementation yet. The decision is ADR-0107 (Accepted);
questions 679 to 682 are decided (the owner, 2027-01-02; §10).
Related: IDEA-0083 (promoted to this plan), ADR-0040 (the patches of Nebula), ADR-0102 and plan 73 (dark services),
ADR-0104 and plan 77 (the identity of the caller of an instance), plan 78 (`magrathea workload run`), ADR-0004 (no cgo),
plan 39 (A10, A12), plan 76 (the rules of the documentation), IDEA-0057 (`Dial` stays there).

## 1. The goal and the non-goals

A Go program becomes an instance of a workload class in its own process, with a normal `go get` and with the patched
Nebula.

| In this plan | Not in this plan |
|--------------|------------------|
| the public package `pkg/workload` (question 682): start, listen, the identity of the caller, status, leave | `Dial`, UDP and cloud OIDC tokens (IDEA-0057) |
| the generated copy of the patched Nebula in `internal/nebula`, for all binaries | changes of Nebula that are not in a patch |
| Linux on amd64 and arm64, without cgo | other systems: the package compiles there, and `Start` gives an error |
| advisories of Nebula stay visible (§5) | a change of the state machine, the wire formats, the server nodes or the feature gate |
| the way back to upstream (§8) | the date of the way back: it depends on upstream |

## 2. The facts (experiments of 2027-01-02 on 91968f6a)

- **The copy operates.** A prototype with the copy and without `replace` built all Go packages of the module (Linux,
  without cgo). The copy compiled for Linux, macOS, Windows, OpenBSD, FreeBSD and Android. The tests of
  `internal/embed`, `internal/overlayproxy`, `internal/nebularun` and `internal/pki` passed.
- **The size:** 28 packages of Nebula, 188 files, approximately 42,500 lines, 1.3 MB (without the tests).
- **All 62 files with an import of Nebula must change** (in `cmd/`, `internal/` and `mobile/`). `magrathea workload run`
  uses `internal/embed`, so a mixture puts two copies into one binary.
- **Two copies in one program give a panic at the start,** not a log line: `cert_v1.proto is already registered`
  (google.golang.org/protobuf), then `duplicate enum registered` (gogo/protobuf). After the change of the registered
  names in our copy, a program with both copies started. The names are not in the wire format.
- **Two copies share the default registry of `go-metrics`.** The counters of both copies then add up. Nebula gets its
  counters by name (`GetOrRegister`), so this gives no error.
- **`govulncheck` does not see Nebula, also not today.** With a test advisory for `github.com/slackhq/nebula` it found
  nothing in the current tree (the `replace` with a directory has no version), nothing in the vendor mode of our check,
  and nothing with the copy. It found the advisory when the same code imported the upstream module. A scan of that
  kind with the pinned database (2026-12-16) for Linux, macOS and Windows found nothing: no known advisory affects
  Nebula 1.12.0. So no patch release is necessary.
- **The module compiles with the unpatched upstream Nebula:** no code uses a function that only a patch has.
- **No type of Nebula is in the exported API** of `internal/embed` or `pkg/serviceid`.
- **The patches that an instance needs:** 0004 (security) and 0003 (an idle connection). It has no outbound rules, so no
  effect of 0001 and 0005 is expected. 0002 is only a field of a log line. The copy has all five, because all binaries
  use it.

These parts depend on `third_party/nebula` or on the module path today:

| Part | Change |
|------|--------|
| `go.mod`, `go.sum`, `vendorHash`, `mobileModules` | no Nebula and no `replace`; the modules of Nebula become direct requirements |
| `nix/magrathea.nix`, `nix/android.nix`, `nix/devshells.nix`, `nix/link-nebula.sh` | no link; the script goes away |
| `android/build-core.sh`, `third_party/nebula.sum` | no download and no patch step |
| `nix/nebula.nix` | stays: the pinned `nebula` binary and the input of the generator |
| the checks `nebula-patches`, `nebula-patches-needed` | stay: they use the source of Nix with the upstream path |
| the check `vendor-nebula-patched` | replaced by `nebula-copy-up-to-date` (§3) |
| the check `govulncheck`, the workflow `fast-checks` | the scan of §5 |
| `nix/release.nix` (SBOM) | the component of §5 |
| `internal/notices/gen` and its tests | an entry for the copy from `internal/nebula/LICENSE` |
| `cmd/magrathea/main.go` | the version of Nebula from the generated file, not from the build information |
| `.golangci.yml` | no lint and no gofmt for `internal/nebula/` |
| `renovate.json` | the rule for Nebula goes away |

## 3. The copy

- **Place:** `internal/nebula`. Another module can not import it directly.
- **Generator:** `internal/nebulagen` (Go). The devshell command `gen-nebula` runs it on `nebula.src` of
  `nix/nebula.nix`, the release with a pinned hash and the patches.
- **What it does:**
  1. It copies the `.go` files (without `_test.go`) and the `.s` files of a fixed list of packages, and `LICENSE`.
     An import of a package of Nebula that is not in the list stops it.
  2. It changes the import path `github.com/slackhq/nebula` to `github.com/scm2342/magrathea/internal/nebula`. It
     changes import statements only, not comments or texts.
  3. It sets the prefix `magrathea.` for the names in the protobuf registries: `cert_v1.pb.go` is generated again from
     its `.proto` file with another package name; in `nebula.pb.go` the names of the `Register` calls change.
  4. It writes `internal/nebula/upstream.go`: the version of Nebula, the names of the patches and the line "Code
     generated … DO NOT EDIT".
- **Check `nebula-copy-up-to-date`:** it runs the generator again and compares the directories, in both directions. It
  is also in the workflow `fast-checks`.
- **Tests of Nebula:** they stay out of the copy. `nebula-patches` runs them on the same source before the generator.
- `.gitattributes` marks the directory as generated.

A change of a patch or of the version: change the patch, run `gen-nebula`, and commit both together
(`third_party/README.md`).

## 4. The package

```go
inst, err := workload.Start(workload.Config{Join: join, StateDir: "/var/lib/app/keys"})
l, err := inst.Listen(80) // a net.Listener
srv := &http.Server{
	Handler:           mux,
	ReadHeaderTimeout: 10 * time.Second,
	ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, callerKey{}, workload.Caller(c))
	},
}
err = srv.Serve(l)
```

| Part | Behavior |
|------|----------|
| `Config` | the fields of `internal/embed.Config` without `Version` and `Now`. The package sets the version and the capabilities itself |
| `Start(Config) (*Instance, error)` | returns at once; the enrollment runs in the background |
| `Instance.Wait(ctx)`, `Status()` | as in the core |
| `Instance.Listen(port uint16) (net.Listener, error)` | also before the enrollment ends |
| `Caller(net.Conn) *serviceid.Identity` | also through a `*tls.Conn` (`NetConn`); nil for a connection that is not from `Listen`, or when the class does not have the option `identity` |
| `ErrStopped`, `ErrIdentityChanged` | `ErrStopped` after a stop; the package closes a connection when the identity of its caller changes |
| `Instance.Leave(ctx)`, `Stop()` | remove the device and the keys; stop and keep the keys |

- **The rule:** no type of Nebula, of `internal/` or of `gen/` is in the exported API. A Go test reads the exported
  types, also the fields and the methods, and permits only the standard library, `pkg/workload` and `pkg/serviceid`.
- The version in the status report is a constant of the package. A test compares it with `VERSION`.
- The C library and `magrathea workload run` continue to use `internal/embed`.
- Before 1.0 the API can change, as `pkg/serviceid`.
- The application gets our minimum version of Go and our minimum versions of the modules. A newer gVisor in the
  application can stop the build. The documentation says it.

## 5. Security

**Advisories must reach us.** The check `govulncheck` gets a second source tree: the same code with the upstream import
path, `require github.com/slackhq/nebula` with the pinned version, and no copy. It scans this tree for each system and
for the minimal build. The workflow `fast-checks` does the same with the current database. A test advisory in a small
local database must give a finding, so that the check can not become blind again. This tree also proves that the
way back compiles (§8). This part does not depend on ADR-0107: it repairs a defect of today, and it is the first step.

**Advisories must reach the users.**

- An advisory of Nebula that affects the copy is a finding of Magrathea, with the release rules of the security rounds.
- The agent writes an advisory for `github.com/scm2342/magrathea` and the request for an entry in the Go vulnerability
  database. The owner publishes the advisory on GitHub with the fixed release and sends the request (question 681). Then
  `govulncheck` of an application finds it. Step g writes this duty into `release/README.md`.
- The SBOMs of a release have the component `github.com/slackhq/nebula` with its version and the list of the patches.
- The documentation says: a scanner does not see Nebula in the module; watch the releases and the advisories of
  Magrathea; `Status` and the server nodes show the version of each instance.

**The threat model (plan 39):** A10 gets the copy with the check of §3. A12 gets "a Go program with `pkg/workload`". The
trust model does not change: for the server nodes it is an instance of the library.

## 6. Tests

| Test | Content |
|------|---------|
| Generator (Go) | a wrong import stops it; comments stay; the registered names change; two runs give the same files |
| `nebula-copy-up-to-date` | the copy is equal to the output of the generator |
| `govulncheck` with the upstream path | the real database has no finding; the test advisory has one |
| Exported API (Go) | the rule of §4; the version |
| `go-package-outside` (Nix) | two programs in modules of their own, without cgo and without `replace` of Nebula: the example of the documentation, and a program that also imports the upstream Nebula. Both start |
| VM test `embed`, a new instance with the Go example | the identity of the caller; the caller loses its group: the connection closes, with and without the option `identity`; a removed rule; an idle connection; a restart with the same device |
| Existing tests | the full check, BSD level A and B, Windows level A and B, the Mac unit tests: each binary has a new import path |

Not tested: arm64 at run time. The idle connection stays shorter than 12 minutes, as in plan 73 §15.

## 7. Documentation and steps

`doc/admin/workload-go.md` is the page for the developer. `doc/admin/workload-library.md`, `workload-run.md` and
`workloads.md` link to it and say when to use which way. Each step delivers its own documents.

| Step | Content | Size |
|------|---------|------|
| a | The scan for advisories of Nebula (§5), with the test advisory; first on the current tree | Small |
| b | The generator, the copy, its check | Medium |
| c | The change of all imports; no `replace`; Nix, Android, notices, SBOM, lint; `third_party/README.md`, `AGENTS.md` | Medium: many files, little logic |
| d | `pkg/workload` with its Go tests | Small |
| e | The check `go-package-outside` | Small |
| f | The VM test | Medium |
| g | The user documentation, plan 39, `CHANGELOG.md`, README; the duty of question 681 in `release/README.md` | Small |

Steps b and c are one commit or directly after each other: no commit has two copies in one binary.

**Exit criteria:**

1. A module outside the repository builds the example with one `require` line, and the instance answers in the VM test.
2. The caller that lost its group loses its open connection (patch 0004 is in the package).
3. `nebula-copy-up-to-date` passes, and it fails after a change by hand.
4. The test advisory for `github.com/slackhq/nebula` gives a finding, and each SBOM names Nebula.
5. No type of Nebula is in the exported API.
6. All checks of §6 pass.

## 8. The way back to upstream

The copy goes away when no patch is necessary. A part of the way (only some binaries on upstream) is not planned: one
binary would have two copies.

| Patch | Condition |
|-------|-----------|
| 0001 conntrack-denied | slackhq/nebula#2132 is in a release |
| 0002 handshake-tries | a pull request with the field is in a release. Else: we drop the number of tries from the measurement of plan 65, with a decision of the owner |
| 0003 accepted-keepalive | a pull request is in a release. Else: a `tcp_timeout` of more than 2 hours for the user-space stacks (instances and proxies); the VM test must show it first |
| 0004 conntrack-peer-certificate | slackhq/nebula#2174 is in a release |
| 0005 conntrack-denied-lifetime | a pull request on top of #2132 and #2174 is in a release. It is security for a host with outbound rules: no replacement in our code is known, so this condition is necessary |

If upstream fixes a flaw in another way, the tests of the patch decide (`nebula-patches-needed`). If upstream refuses
0001, 0004 or 0005, the copy stays, and the owner decides again.

**The reports wait (question 680).** We send nothing for 0002, 0003 and 0005 until the maintainers answer on #2132 or
#2174. Until then, no date for the end of the copy is possible, and it can stay for many releases. After the first
answer, the agent writes the patches and the texts, and the owner decides which ones go to upstream. 0005 needs both
pull requests; 0002 and 0003 need none. No step of release 0.61 depends on upstream.

The steps:

1. Change the version and the hash in `nix/nebula.nix`. `nebula-patches-needed` names each patch that is not necessary;
   remove it. Continue only when none is left.
2. Run the scan tree of §5 with the new version: it already has the upstream import path.
3. Change the import path in all files with a script, and add `require github.com/slackhq/nebula`. Delete
   `internal/nebula`, `internal/nebulagen`, `gen-nebula` and the check of the copy.
4. Set back: the version in `main.go` (the build information), the SBOM, the notices, the lint. `govulncheck` needs no
   second tree, because there is no `replace` line.
5. Run `update-vendor-hash`, all tests of §6 and the VM tests of the patches (`embedded-pki-reload`, `gatekeeper`,
   `embed`).
6. Write the ADR that supersedes ADR-0107. Write into `CHANGELOG.md` that scanners see Nebula again.

An application only updates its version of Magrathea: the API does not change. If it also imports Nebula, it then has
one copy, with the higher version of the two requirements.

## 9. Risks

| Risk | Control |
|------|---------|
| Nebula has an advisory, and a user does not see it | §5; question 681 |
| A later Nebula registers a new global name, and two copies give a panic again | `go-package-outside` starts a program with both |
| Somebody edits the copy | `nebula-copy-up-to-date`, also in `fast-checks` |
| The patches never go upstream, or late: the reports wait (question 680) | the copy stays correct without a limit of time (§3, §5); each upgrade of Nebula ports the patches, as today; the scan tree keeps the way back open |
| The many changed imports conflict with other work | step c is early in the release and in one commit |
| An old instance stays in an application | the version in the status report |

## 10. Decisions (the owner, 2027-01-02)

- **Question 679:** ADR-0107 is accepted.
- **Question 680:** the reports of 0002, 0003 and 0005 wait for an answer of the maintainers on #2132 or #2174 (§8).
- **Question 681:** Magrathea publishes its own advisory when an advisory of Nebula affects the copy (§5).
- **Question 682:** the package is `pkg/workload`. The name `embed` is also a package of the Go standard library.

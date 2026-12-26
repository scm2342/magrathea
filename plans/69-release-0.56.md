# 69. Release 0.56: the keys of the server process, the log of `up`, diagrams in the documentation

Status: design done (2026-12-26), release 0.56; questions 607 to 614 decided by the owner; revised after the design
review of 2026-12-26 (§9).
Related: ADR-0100 (the keys of the server process), ADR-0049 (the signer), ADR-0062 (the keys of a device), plan 30
(S-571, S-572, S-573), IDEA-0066 (the log of `up`), IDEA-0067 (diagrams), plan 57 step i (the wrapping keys on
OpenBSD and FreeBSD), plan 58 (the WireGuard bridge), plan 62 (PQ-02), plan 39 (the threat model), ADR-0009 (the
output of Nebula), ADR-0002, ADR-0003.

## 1. The scope

| Part | What | Source |
|------|------|--------|
| A | The keys of the server process (credential key, share key, Nebula key, bridge keys) encrypted with wrapping keys | S-571, questions 607 and 611, ADR-0100 |
| B | The wording of the section "Relays" | S-572, question 608 |
| C | A size limit for `nebula.log` of `magrathea up` | S-573, questions 609 and 612, IDEA-0066 |
| D | Diagrams in the documentation: the rule, three groups, the checks | IDEA-0067, questions 610 and 613 |
| E | The long-poll of the agent: no next address after its normal end; the error of each address | the check of v0.55.0, the design review E1 |
| G | `serviceid.FileListener`: the identity of the caller for a Go backend on a socket of systemd | question 614, a report of 2026-12-26 |
| F | The rotation after v0.55.0: `VERSION`, the Helm charts, the upgrade test, the frozen schemas | `release/README.md` step 4 |

Not in the scope: the additions of IDEA-0066 (the warnings of Nebula in the terminal of `up`, journald), IDEA-0007
(a seal with a condition on the boot state), the encryption of the other data of the state.

## 2. The decisions

| Question | Decision |
|----------|----------|
| 607 S-571 | Release 0.56 (ADR-0100). The docs first. The limits stay, and the docs say them. |
| 608 S-572 | Release 0.56. |
| 609 S-573 | Release 0.56 with the fix of IDEA-0066. The additions of the idea stay in the idea. |
| 610 IDEA-0067 | Release 0.56, all of it: the rule in `AGENTS.md`, the three groups, the checks. The owner checks the drawn diagrams on GitHub, Forgejo and a phone. |
| 611 No wrapping key | Under systemd, the server refuses to start without its credential; `-allow-plain-keys` starts with plain files and the report `none`. An encrypted file without a wrapping key always stops the start. |
| 612 The rotation of `nebula.log` | In `up`, with hardened file operations, and the truncation first. |
| 613 The Mermaid check | `check` renders each block (`doc-diagrams`), and a Go rule test checks the format rules. |

The defaults that the agent decided (the owner can change each one):

- **Two wrapping keys** (`server-key`, `nebula-key` in the file `server-nebula-key.cred`), not one, and not the key of
  the signer (ADR-0100).
- **No feature gate** for part A: it changes only local files of one node, not the state or a wire format. The report
  uses the existing field (the weaker seal).
- **Part E** changes the fallback only for the normal end of a long-poll; the order of the addresses does not change.

## 3. Part A: the keys of the server process (ADR-0100)

### 3.1 The files

| File in `/var/lib/magrathea-server/` | Mode | Wrapping key | Readers |
|--------------------------------------|------|--------------|---------|
| `keys/credential.key.enc` | 0600 | `server-key` | the server process |
| `keys/credential-share.key.enc` | 0600 | `server-key` | the server process |
| `keys/nebula.key.enc` | 0640 | `nebula-key` | the server process (its public key), `magrathea nebula` of the node |
| `keys/<id>.nebula.key.enc`, `keys/<id>.wireguard.key.enc` | 0640 | `nebula-key` | the bridge supervisor of the node |
| `server-key.cred`, `server-nebula-key.cred` | 0600 | (systemd-creds) | systemd, for the units |
| `key-protection` | 0644 | | the server process (the seal: `credential` or `host`) |

On OpenBSD and FreeBSD, the two wrapping keys are files in `/var/db/magrathea-server-keys/` (0700, the server user).

### 3.2 The writers

Each place that writes one of these keys gets the wrapping key (`internal/keystore`) and writes only `<name>.enc`:

- the start of a new network (`internal/servernode/servernode.go`, the files of the first node);
- the share key of a node that has none (`servernode.go`, at the start);
- the credential key from a share (`credentialShares`, `servernode.go`);
- a rotation of the credential key, when it writes the file;
- the keys of a bridge (`bridgeKeys`, `internal/servernode/wgbridge.go`: a `wgbridge.Keys` with the store);
- the generation of the Nebula configuration: `pki.key` is `keys/nebula.key.enc`;
- `server init`, `server join` (`internal/servernode/join.go`) and `server restore`: they run before the unit,
  without a credential; they write plain files, and the migration (§3.3) encrypts them at the first start.

A reader takes `<name>.enc` when it is there. A test lists the files of `keys/` after each path (no file other than
`.enc`, `.crt` and `.pb`), so that a new writer can not skip the encryption.

### 3.3 The migration

At each start, before the first use of a key:

1. Remove the temporary files of an earlier write (`keys/<name>.tmp-*`).
2. For each plain key file: write `<name>.enc` (atomic, the mode of §3.1), sync the directory, read it back, decrypt
   it, compare the key with the plain file.
3. For `nebula.key`: write a new generation of the Nebula configuration with `nebula.key.enc`, and wait until Nebula
   of the node has loaded it (as for each generation). The bridge supervisor gets the new paths in the same way.
4. Remove the plain file.

After an interruption, both files can be there: the encrypted file wins when both have the same key. When they have
different keys, the start stops with an error that names both files (no automatic choice; the runbook says what to
do). A failed comparison stops the start; the plain file stays.

### 3.4 No wrapping key (question 611)

- An encrypted key file without a wrapping key, or one that the wrapping key can not open: the start stops. The node
  does not make a new share key or a new Nebula key in its place (today a missing file means "no key":
  `readKey`, `servernode.go`).
- Under systemd (`CREDENTIALS_DIRECTORY` set) without `server-key` or `nebula-key`: the start stops, as the signer.
- `-allow-plain-keys`: the start with plain files (a lab, a host without systemd, an emergency); a warning at each
  start; the report `none`.

### 3.5 The units and the installation

- `contrib/systemd/magrathea-server-key.service` (new; as `magrathea-signer-key.service`): `magrathea server
  -dir /var/lib/magrathea-server -make-wrapping-keys`, with the conditions on the two `.cred` files and on
  `key-protection`. `-make-wrapping-keys` refuses when `.enc` files are there without the credential files.
- `magrathea-server.service`: `Requires=` and `After=` the key unit; `LoadCredentialEncrypted=server-key:…` and
  `LoadCredentialEncrypted=nebula-key:/var/lib/magrathea-server/server-nebula-key.cred`.
- `magrathea-server-nebula.service` and `magrathea-server-wgbridge.service`: `After=` the key unit and
  `LoadCredentialEncrypted=nebula-key:/var/lib/magrathea-server/server-nebula-key.cred`.
- `nix/module.nix`: the same units and lines. `magrathea install -server` installs the new unit.
- OpenBSD and FreeBSD (`install_bsd.go`, `serverservice.go`, the rc scripts): the folder of §3.1, made at the install;
  the guard of `-make-wrapping-keys` as for the signer.
- `magrathea server run` gets `-wrapping-key`, `-nebula-wrapping-key` (files; default: the credentials of the unit)
  and `-allow-plain-keys`.

### 3.6 The report and its texts

The field `key_protection` of the node is the weaker one of the signer and the server process, in the order
`credential` (TPM), `host`, `file`, `none`. The warnings of the review and of `admin node list`
(`internal/server/nodes.go`, `posturetext.go`) and `doc/admin/server-nodes.md`
say "the keys of the node", not "the signer of the node".

### 3.7 The documentation (first, before the code)

- `doc/admin/server-nodes.md` ("The state of a node is not encrypted at rest"): which key files there are, which are
  encrypted and with what, which stay plain (`owner.mgjoin`), the limits of ADR-0100, and that a credential node needs
  disk encryption without a TPM; the folder of the wrapping keys on OpenBSD and FreeBSD, and that a backup must not
  take it.
- `doc/admin/runbooks.md`: the loss of the TPM or of a credential file (replace the node; the credential key from a
  share; with one credential node it is lost: a second credential node); two key files with different keys.
- The installation of a server node and the upgrade notes: the new unit; no way back to 0.55; the rotation of the
  credential key and of the node keys for a network whose disks or backups were not protected. Step b checks which
  command rotates the credential key and whether `admin node rotate-keys` makes a new `nebula.key`; a missing command
  is a new idea, not part of 0.56.
- `CHANGELOG.md`: **changed files** of a server node; no downgrade.
- Plan 39 (the threat model), plan 62 (PQ-02: the files are encrypted at rest; the box stays).

### 3.8 Tests

- **Fails first:** after the first start with wrapping keys, `keys/` has no plain key file (`internal/servernode`).
- The migration of a data directory of 0.55; a leftover `*.tmp-*`; an interruption after the write of `.enc` and
  after the new generation (both files); two files with different keys; a failed comparison (a wrong wrapping key):
  the start stops and the plain file stays.
- An `.enc` file without a wrapping key and with a wrong one: the start stops, no new share key, no plain file.
- Under systemd without the credential: the start stops; with `-allow-plain-keys`: the start, the warning, `none`.
- A new share key, the credential key from a share, a rotation and a new bridge write no plain file (the test of
  §3.2).
- The Nebula process (only `nebula-key`) can not open `credential.key.enc` (the wrong key, the name in the additional
  data).
- A copy of the data directory without the wrapping keys opens no record of the table `credentials`.
- The report: the weaker value for each pair; the texts.
- `-make-wrapping-keys` with `.enc` files and no credential: it refuses.
- `server init` and `server join`, then the first start of the unit; the restore path.
- A credential node that lost its key files gets the credential key from a share again.
- The VM tests: the server node with the NixOS module and a software TPM (`credential`), and one without a TPM
  (`host`), each with the three units that load `nebula-key`; the upgrade test from v0.55.0 (the migration of a node
  of the tag; then a restart of `magrathea-server-nebula` and a reboot, and a handshake with the lighthouse);
  `bsdLevelBServer` on OpenBSD and FreeBSD.
- `contrib/` and `nix/module.nix` equal (the existing check).

## 4. Part B: the wording of "Relays" (S-572)

Replace the first sentence of the section "Relays" of `doc/admin/server-nodes.md`: when two devices can not make a
direct tunnel (for example, each one is behind its own NAT: a phone behind a carrier NAT and a host behind a home
router), a server node can be a Nebula relay; it forwards the traffic of the tunnel between the two devices; one
relay serves many pairs of devices. The NAT is an example, not a condition. Add the link to `routing.md` for a network
behind a device. The diagram of the relay (part D, group 3) comes on the same page.

## 5. Part C: the size limit of `nebula.log` (S-573, IDEA-0066, question 612)

`up` runs only on Linux (`cmd/magrathea/up_other.go`). Nebula has `nebula.log` open with `O_APPEND`, so a truncation
gives no sparse file.

1. **A hardened open** in the folder of the user (`userDir`): a new primitive opens a name without a block
   (`O_NONBLOCK`, no symbolic link), checks with `fstat` that it is a regular file with one link and the owner is the
   user, and gives one descriptor (`O_RDWR`) for the size, the copy and the truncation. A rename primitive renames
   inside the folder (`renameat`). A FIFO, a directory, a hard link or a file of another owner with one of the names:
   no rotation, one warning.
2. **The check** at the supervision of Nebula (each 5 s or later: `ensure()` and the restart of the agent can delay
   it): the size of `nebula.log` against 5 MB.
3. **The truncation has priority.** Above the limit: copy the last 5 MB (not the whole file) into a temporary file of a
   fixed name, rename it to `nebula.log.1`, then truncate `nebula.log` to zero. When the copy fails (a full disk), or
   the file is above 2 × the limit while `nebula.log.1` is still there, truncate without a copy (one warning).
4. **The compression** in one goroutine at a time (its trigger: `nebula.log.1` is there): gzip into a temporary file
   of a fixed name, the rename to `nebula.log.1.gz`, then the removal of `nebula.log.1`. A failure leaves
   `nebula.log.1`; the next check tries again. The goroutine has a context, and `up` waits for it before it closes the
   folder.
5. **A failed start of Nebula:** `up` records the size of `nebula.log` before the start, and prints only the new lines
   after it: at most 20 lines and 4 KB, each line at most 200 characters, control characters escaped; once for each
   series of failures, not at each check.
6. `magrathea down -purge` removes the state folder with the old files already: a test only.

The lines between the copy and the truncation are lost (accepted, IDEA-0066). Tests: the rotation while a writer
writes with `O_APPEND`; a failure of the compression; a full disk (the truncation without a copy); a file above 2 × the
limit; a symbolic link, a hard link, a FIFO and a directory with each name; the print of the new lines only, with
control characters; `down -purge`. The documentation: `doc/user/join.md` (the part of `up`): the file, the limit and
the old file.

The defaults of the implementation (the agent decided them): the check also runs once at the start of `up`, before
the first start of Nebula; the copy starts at the first complete line of the last 5 MB; the compression reads at most
5 MB of `nebula.log.1`; the print takes the last 20 lines of the last 4 KB and escapes also the format characters (for
example a change of the text direction) and invalid UTF-8; `ensure()` stops its wait when Nebula already ended.

## 6. Part E: the long-poll and the error of each address

The check of v0.55.0 failed once in `internal/agent` `TestKeyRotation`: "step after the rotation: unavailable: dial
tcp 10.87.0.1: network is unreachable". The design review found the probable cause (E1): the node ends a long-poll
with `deadline_exceeded` when the deadline of the request ends (`internal/server/agent.go`), and this answer can come
before the timer of the agent. `agentCallOnce` (`internal/agent/join.go`) takes `deadline_exceeded` as a reason for
the next address, tries the overlay address (it fails at once without Nebula), and `longPollEnded` then gets the error
of the overlay address, not the end of the long-poll. The test has no Nebula, so the overlay address is the last one.

1. **The fallback** (fails first: a node that ends the long-poll with `deadline_exceeded` before the timer of the
   client; the step must end without an error and without a call to the next address): the normal end of a long-poll
   (`deadline_exceeded` from the node that answered, while the deadline of the long-poll is near) does not go to the
   next address.
2. **The error of each address:** when each address fails, the error is a type `addrErrors`: its text names each
   address with its error (in the order of the tries; equal texts once; at most 200 characters for each address and 1
   KB for all); `Unwrap()` gives the last error, so `connect.CodeOf`, `errors.Is`, `retryable`, `longPollEnded` and
   `internal/errtext` (the text and the exit code) see the same error as today. One address: its error, unchanged.
3. The list of the addresses is for the log and the tests; the frontends keep their texts (`errtext`).

The defaults of the implementation (the agent decided them): "near the deadline" is the last second before the
deadline of the long-poll, and the timer of the agent did not fire; the text starts with "each address failed:";
`internal/errtext` shows only the text of the last address (the method `LastAddress`).

## 7. Part D: diagrams in the documentation (IDEA-0067, question 613)

- **The rule** in `AGENTS.md`, "User documentation" (the text of IDEA-0067, "Idea"), with two changes of the review:
  the diagram comes after the first paragraph of a page (`magrathea docs` and MCP show the source text), and the lines
  of a Mermaid block can be longer than 120 characters.
- **The format:** Mermaid in fenced blocks; only `flowchart`, `sequenceDiagram` and `stateDiagram-v2`; no colors, no
  links, no icons, no `box` (older hosts). The text stays the reference; each security statement is also in the text.
- **The three groups** of IDEA-0067 ("The places"), in their order. The drafts get the corrections of the review (D4)
  before they go in: draft B connects to the backend first and then finds the identity (`internal/overlayproxy`); the
  supervisor checks the path again before it connects (drafts A and B); the backend checks the peer before it reads
  the header (draft B); the first connection of the operator has the TLS pins of the chart, the answer has the chain of
  manifests and the statement, and "outside the scope" is exact (draft C); the chain is checked when the sidecar loads
  its file, and a header can have only addresses (draft D). Each diagram is checked against the code again.
- **The text near a diagram becomes shorter**, without a lost fact (the review of each page compares).
- **The checks:**
  - `doc-diagrams` (in `check`): an extractor finds each Mermaid block of `doc/` with its file and line; `mermaid-cli`
    with headless Chromium renders each one in the Nix sandbox (the source of the derivation is only `doc/`); a
    failure names the file and the line. A self-test renders a known bad block and must fail.
  - A Go rule test (`internal/userdocs`): the type of each block is one of the three; no `style`, `classDef`, `click`,
    link or icon; each fence is closed.
- `magrathea docs` and MCP show the source text of a block; the web GUI does not show the documentation.
- The owner checks the drawn diagrams on GitHub, Forgejo and a phone (light and dark); the plan 14 row marks it.

## 7a. Part G: `serviceid` on a socket of systemd (question 614)

A Go backend of a service with the option `identity` can not use `pkg/serviceid` on a host that root joined when the
backend does not run as root: the supervisor wants a listener with the recorded uid (root), and `serviceid.Listen`
makes the socket itself (the listener then has the uid of the backend). A systemd socket unit gives a listener of root,
but the package has no function for a listener that it did not make (`Accept` and `Conn` are not exported;
`serviceid.From` works only with its own connections). A copy of the code (about 40 lines) does not get later fixes
(S-477) and `From` does not work with it. The C library has no gap: it accepts on a listener of the application.

- `FileListener(l *net.UnixListener, proxyUID int) (net.Listener, error)`: the `Accept` of `Listen` (the check of the
  peer uid, a `*Conn`, the deadlines of the header and the close after a bad header). It does not change the mode of
  the socket, and it does not remove the socket file at `Close` (`SetUnlinkOnClose(false)`). The same `supported()`
  check as `Listen` (Linux only). `Listen` calls it after `ListenUnix` and `Chmod`: one `Accept`.
- No systemd code in the package: the caller makes the listener (`net.FileListener` of fd 3, or a library).
- A compatible addition to the API version 0; `CHANGELOG.md`.
- Tests: a listener of the test wrapped with `FileListener`: the proxy uid gets through and `From` gives the identity;
  another uid is closed; a bad header closes the connection; `Close` keeps the socket file; the mode does not change.
  The VM test of the identity of the services of a device: a systemd socket unit (`SocketUser=` root,
  `SocketGroup=magrathea-services`, `SocketMode=0660`), a small Go backend with `FileListener` as a system user, root
  sets the backend `unix:`; a connection through the proxy gives the identity, and `magrathea-serviceid probe` shows
  that the backend refuses false headers.
- Docs: `doc/admin/service-identity.md` (Go: a second example with a socket of systemd; the rule "a host that root
  joined: a socket unit and `FileListener`; a host that a user joined: `Listen` as that user"; "A backend without code
  for the check": a Go backend with the check uses `FileListener` with the same socket unit);
  `doc/admin/services.md`, "The owner of the socket": a link to the example.

## 8. The steps

| Step | Content |
|------|---------|
| a | F: the rotation after the push of v0.55.0 (`VERSION` 0.56.0, the Helm charts, the upgrade test from v0.55.0; the schemas are done: 75873dfb). |
| b | A: the docs (§3.7), then the code, the units, the module, the BSD files, the tests (§3.8). Done (2026-12-26): the changes of the code in §9 (the second table); `bsdLevelBServer` passed on OpenBSD and FreeBSD (the rest of `check-bsd` in step e). |
| c | E (§6), then C (§5) and B (§4). E and C done (2026-12-26); B done (16d2dd32). |
| d | D: the rule and the two checks, then group 1, group 2, group 3 (one commit for each page or two). Done: 23 diagrams on 15 pages; the check `doc-diagrams` and `TestMermaidRules`; not tested: the drawn diagrams on the hosts (plan 14). |
| d2 | G (§7a). Done: `serviceid.FileListener`, its unit tests, the part of the VM test `device-services` (a Go backend on a socket of systemd; the probe through a relay as `magrathea-services`), the docs. |
| e | The security round; the full check, `check-bsd`, `check-windows`, `check-darwin`; the release. The security round SR-2026-12-26b is done (S-574 to S-587, all fixed; plan 30); the VM test `server-keys` reboots n1 with its TPM seal too. |

## 9. The design review (2026-12-26)

Two reviewers (Fable): part A, and parts B to E. The reports are in `.cache/design-review-056/` (not in git). The
agent checked A1 to A4 and E1 against the code.

| Finding | Answer |
|---------|--------|
| A1 (high) `magrathea nebula` decrypts only a path with `.enc`; the node writes `keys/nebula.key` into its configuration and makes a new generation only on a change | The generation names `nebula.key.enc`; the migration writes a new generation and waits for it before it removes the plain file (§3.2, §3.3). |
| A2 (high) a credential has its name in the file; one file can not load under two names | One name `nebula-key` in all units of the node (§3.5, ADR-0100). |
| A3 (medium) the keys of the WireGuard bridges of a node stay plain | Encrypted with `nebula-key`; the bridge unit loads it (§3.1, §3.2, §3.5). |
| A4 (high) an `.enc` file without a wrapping key reads as "no key": a new share key, no credential node | The start stops (§3.4). |
| A5 (medium) no credential under systemd | Question 611: the start stops; `-allow-plain-keys`. `Requires=` the key unit. |
| A6 (medium) the values of the report and the texts | The order `credential`, `host`, `file`, `none`; the texts say "the keys of the node" (§3.6). |
| A7 (medium) the loss of the TPM or of a credential; no guard against a new wrapping key | The guard of `-make-wrapping-keys`; the runbook; the consequence in ADR-0100. |
| A8 (medium) the temporary files, two different files, the sync, the modes, `owner.mgjoin`, the old keys stay valid | §3.1, §3.3, §3.7 (the upgrade notes: the rotation). |
| A9 (low) the folder on OpenBSD and FreeBSD | `/var/db/magrathea-server-keys/` (§3.1); the backup exclusion in the docs. |
| A10 (low) the two-key split | Confirmed. |
| E1 (medium) the normal end of a long-poll goes to the next address | The fix of the fallback (§6 item 1), with a failing test. |
| E2 (medium) a joined error changes the classification | The type `addrErrors` with `Unwrap()` of the last error (§6 item 2). |
| E3, E4 (low) the frontends; the repetition | The list only in the log and the tests; equal texts once, the limits (§6). |
| C1 (medium) root and the files of the user | Question 612: the hardened open (§5 item 1). |
| C2 (medium) the limit fails on a full disk and after a crash | The truncation has priority; the last 5 MB only (§5 item 3). |
| C3 (medium) the rotation as the user | Question 612: in `up`. |
| C4 to C6 (low) the old lines, the delay of the check, the goroutine | §5 items 2, 4, 5. |
| C7 (info) `O_APPEND`, `down -purge`, Linux only, the doc page | §5. |
| D1, D2 (medium) Chromium in `check`; the format rules | Question 613: both checks (§7). |
| D3 (low) `box` on older hosts | No `box` (§7). |
| D4 (low to medium) the drafts B, C, D | The corrections (§7). |
| D5 (low) the line length, the place of the diagram | The rule (§7). |
| B1 (low) the NAT is an example, not a condition | §4. |

The implementation of part A (step b) changed these points (the conservative option each time):

| Point | Decision in the code |
|-------|----------------------|
| The reboot of the upgrade test | The test VM boots the system of v0.55.0, so a reboot gives the old system. The test stops all units, removes their folders in `/run` and starts them again (a cold start) in place of the reboot. The VM test `server-keys` has a real reboot. |
| `Requires=` | The units `magrathea-server-nebula` and `magrathea-server-wgbridge` also have `Requires=magrathea-server-key` (not only `After=`), as `magrathea-server`. |
| No wrapping key outside systemd | `server run` stops without wrapping keys also outside systemd (not only under systemd), except with `-allow-plain-keys`. The manual starts of the tests (`netns-matrix`, Android, Darwin level B) use the flag. |
| The removal of a plain `nebula.key` | After the new generation, the node removes the plain Nebula and bridge keys when the reload of Nebula did not fail (`nebulactl.ErrCommand`) or when Nebula does not run. It does not wait for the supervisor of the bridges: their next start reads the new configuration. |
| `-make-wrapping-keys` | A flag of `magrathea server` (`magrathea server -dir <dir> -make-wrapping-keys`), as `magrathea signer -make-wrapping-key`. |
| The BSD folder | The supervisor makes `/var/db/magrathea-server-keys/` and the two files at its start (as the key of the signer), not `install`. `install -purge` removes it. |
| Step b, the rotation | No command rotates the credential key directly: a new credential key comes only with `admin node credentials <node> off` or the removal of a credential node (two or more credential nodes). `admin node rotate-keys` makes only a new node key and vote key in the signer: no new `nebula.key`, no new share key. The docs say it; a command is IDEA-0068. |

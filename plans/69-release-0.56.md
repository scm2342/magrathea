# 69. Release 0.56: the keys of the server process, the log of `up`, diagrams in the documentation

Status: draft (2026-12-26), release 0.56; questions 607 to 610 decided by the owner. The design review follows (§9).
Related: ADR-0100 (the keys of the server process), ADR-0049 (the signer), ADR-0062 (the keys of a device), plan 30
(S-571, S-572, S-573), IDEA-0066 (the log of `up`), IDEA-0067 (diagrams), plan 57 step i (the wrapping keys on
OpenBSD and FreeBSD), plan 62 (PQ-02), plan 39 (the threat model), ADR-0009 (the output of Nebula), ADR-0003.

## 1. The scope

| Part | What | Source |
|------|------|--------|
| A | The credential key, the share key and the Nebula key of the server process encrypted with wrapping keys | S-571, question 607, ADR-0100 |
| B | The wording of the section "Relays" | S-572, question 608 |
| C | A size limit for `nebula.log` of `magrathea up` | S-573, question 609, IDEA-0066 |
| D | Diagrams in the documentation: the rule, three groups, a check | IDEA-0067, question 610 |
| E | The error of a call to the server nodes names the error of each address | the check of v0.55.0 (§6) |
| F | The rotation after v0.55.0: `VERSION`, the Helm charts, the upgrade test, the frozen schemas | `release/README.md` step 4 |

Not in the scope: the additions of IDEA-0066 (the warnings of Nebula in the terminal of `up`, journald), IDEA-0007
(a seal with a condition on the boot state), the encryption of the other data of the state.

## 2. The decisions

| Question | Decision |
|----------|----------|
| 607 S-571 | Release 0.56 (ADR-0100). The docs first. The limits stay, and the docs say them. |
| 608 S-572 | Release 0.56. |
| 609 S-573 | Release 0.56 with the fix of IDEA-0066. The additions of the idea stay in the idea. |
| 610 IDEA-0067 | Release 0.56, all of it: the rule in `AGENTS.md`, the three groups, a check of each Mermaid block. The owner checks the drawn diagrams on GitHub, Forgejo and a phone. |

The defaults that the agent decided (the owner can change each one):

- **Two wrapping keys** (`server-key`, `server-nebula-key`), not one, and not the key of the signer (ADR-0100).
- **The Nebula unit of the node** loads `server-nebula-key` under the name `nebula-key`
  (`LoadCredentialEncrypted=nebula-key:/var/lib/magrathea-server/server-nebula-key.cred`): `magrathea nebula`
  decrypts `nebula.key.enc` as on a device (ADR-0062), without a change.
- **The report** of the key protection is the weaker seal of the signer and the server process: no new field, no
  gate (ADR-0100).
- **No feature gate** for part A: it changes only local files of one node, not the state or a wire format.
- **The Mermaid check** renders each block with `mermaid-cli` in the Nix sandbox (headless Chromium, as the GUI
  gallery) and throws the result away: a syntax error fails the check `doc-diagrams`.
- **Part E** is a fix of the diagnosis only: the order of the addresses and the fallback do not change.

## 3. Part A: the keys of the server process (ADR-0100)

### 3.1 The files

| File in `/var/lib/magrathea-server/` | Wrapping key | Readers |
|--------------------------------------|--------------|---------|
| `keys/credential.key.enc` | `server-key` | the server process |
| `keys/credential-share.key.enc` | `server-key` | the server process |
| `keys/nebula.key.enc` | `server-nebula-key` | the server process (its public key), `magrathea nebula` of the node |
| `server-key.cred`, `server-nebula-key.cred` | (systemd-creds) | systemd, for the units |
| `key-protection` | | the server process (the seal: `tpm` or `host`) |

### 3.2 The writers

Each place that writes one of the three keys gets the wrapping key and writes only `<name>.enc`:

- the start of a new network (`internal/servernode/servernode.go`, the files of the first node);
- the share key of a node that has none (`servernode.go`, at the start);
- the credential key from a share (`credentialShares`, `servernode.go`);
- a rotation of the credential key, when it writes the file;
- `server join` (`internal/servernode/join.go`) and `server init`: they run before the unit, without a credential;
  they write plain files, and the migration (§3.3) encrypts them at the first start.

A reader takes `<name>.enc` when a wrapping key is there, and refuses to start when a key is only plain and the
migration fails. A test lists each writer (a search of the code for the file names), so that a new writer can not
skip the encryption.

### 3.3 The migration

At each start, before the first use of a key: for each plain key file, write `<name>.enc` (atomic), read it back,
decrypt it, compare the key with the plain file, then remove the plain file. When both files are there after an
interruption, the encrypted file wins after the same comparison. A comparison that fails stops the start with an
error that names the file; the plain file stays.

### 3.4 The units and the installation

- `contrib/systemd/magrathea-server-key.service` (new; as `magrathea-signer-key.service`): `magrathea server
  -dir /var/lib/magrathea-server -make-wrapping-keys`, with the conditions on the two `.cred` files and on
  `key-protection`.
- `magrathea-server.service`: `Wants=` and `After=` the key unit, `LoadCredentialEncrypted=server-key:…` and
  `LoadCredentialEncrypted=server-nebula-key:…`.
- `magrathea-server-nebula.service`:
  `LoadCredentialEncrypted=nebula-key:/var/lib/magrathea-server/server-nebula-key.cred`.
- `nix/module.nix`: the same units and lines. `magrathea install -server` installs the new unit.
- OpenBSD and FreeBSD (`install_bsd.go`, the rc scripts): the two wrapping keys are files of the server user outside
  the data directory, as the file of the signer (plan 57 step i).
- `magrathea server run` gets `-wrapping-key` and `-nebula-wrapping-key` (a file; default: the credentials of the
  unit), as `magrathea signer -wrapping-key`.

### 3.5 The documentation (first, before the code)

- `doc/admin/server-nodes.md` ("The state of a node is not encrypted at rest"): which key files there are, which are
  encrypted and with what, the limits of ADR-0100, and that a credential node needs disk encryption without a TPM.
- `doc/admin/installation` parts of a server node and the upgrade notes: the new unit, no way back to 0.55.
- `CHANGELOG.md`: **changed files** of a server node; no downgrade.
- Plan 39 (the threat model), plan 62 (PQ-02: the files are encrypted at rest; the box stays).

### 3.6 Tests

- **Fails first:** after the first start with wrapping keys, `keys/` has no plain `credential.key`,
  `credential-share.key` or `nebula.key` (`internal/servernode`).
- The migration of a data directory of 0.55; an interruption after the write of `.enc` (both files); a comparison
  that fails (a wrong wrapping key): the start stops and the plain file stays.
- A new share key, the credential key from a share, and a rotation write no plain file.
- A copy of the data directory without the wrapping keys opens no record of the table `credentials`.
- The writers test (§3.2).
- The VM tests: the server node with the NixOS module and a software TPM (`tpm`), and one without a TPM (`host`);
  the upgrade test from v0.55.0 (the migration of a node of the tag); `bsdLevelBServer` on OpenBSD and FreeBSD.
- `contrib/` and `nix/module.nix` equal (the existing check).

## 4. Part B: the wording of "Relays" (S-572)

Replace the first sentence of the section "Relays" of `doc/admin/server-nodes.md` with the text of the report: each
device is behind its own NAT; the relay forwards the traffic between the two devices of one tunnel; one relay serves
many pairs. Add the link to `routing.md` for a network behind a device. The diagram of the relay (part D, group 3)
comes on the same page.

## 5. Part C: the size limit of `nebula.log` (S-573, IDEA-0066)

The design of IDEA-0066, without its additions:

1. At its check of Nebula (each 5 s), `up` compares the size of `nebula.log` with 5 MB.
2. Above the limit, and when no `nebula.log.1` is there: a copy into a temporary file (at most the size that it saw at
   step 1 plus 1 MB: the user can replace the file), the rename to `nebula.log.1`, then the truncation of
   `nebula.log` to zero. Nebula continues to write into the same open file.
3. In a goroutine (the checks do not wait): gzip of `nebula.log.1` into a temporary file, the rename to
   `nebula.log.1.gz`, then the removal of `nebula.log.1`. A failure leaves `nebula.log.1`; the next check tries again.
4. Each operation through `userDir` (F25: no symbolic link, the owner is the user).
5. When Nebula does not start, `up` prints the last 20 lines of `nebula.log`, not only its path.
6. `magrathea down -purge` removes `nebula.log.1` and `nebula.log.1.gz` too.

The lines between the copy and the truncation are lost (accepted, IDEA-0066). Tests: a rotation while a writer
writes (the file keeps its descriptor, the new lines are in `nebula.log`); a failure of the compression; a symbolic
link with the name of each file; `down -purge`; the last lines at a failed start. `doc/user/` (the page of `up`):
the limit and the old file.

## 6. Part E: the error of each address

The check of v0.55.0 failed once in `internal/agent` `TestKeyRotation` with "dial tcp 10.87.0.1: network is
unreachable". The test has no Nebula, so the overlay address was the last address; the error of the underlay address
before it was lost. `agentCallOnce`, `agentCallOn` and `CallAs` (`internal/agent/join.go`) return only the error of
the last address.

Fix: when each address fails, the error names each address with its error (in the order of the tries; at most the
first 200 characters of each). The order, the fallback and `retryable` do not change. Test (fails first): two
addresses that fail with different errors; the error has both. Then `TestKeyRotation` shows the real error if it
fails again.

## 7. Part D: diagrams in the documentation (IDEA-0067)

- **The rule** in `AGENTS.md`, "User documentation" (the text of IDEA-0067, "Idea").
- **The format:** Mermaid in fenced blocks; only `flowchart`, `sequenceDiagram` and `stateDiagram-v2`; no colors, no
  links, no icons. The text stays the reference; each security statement is also in the text.
- **The three groups** of IDEA-0067 ("The places"), in their order. The drafts A to D are checked against the code
  before they go in (for example the TLV numbers, the names of the units, the order of the checks).
- **The text near a diagram becomes shorter**, without a lost fact (the review of each page compares).
- **The check `doc-diagrams`:** each Mermaid block of `doc/` renders with `mermaid-cli`; a failure names the file and
  the line. In `check`.
- `magrathea docs` and MCP show the source text of a block; the web GUI does not show the documentation.
- The owner checks the drawn diagrams on GitHub, Forgejo and a phone (light and dark); the plan 14 row marks it.

## 8. The steps

| Step | Content |
|------|---------|
| a | F: the rotation after the push of v0.55.0 (`VERSION` 0.56.0, the Helm charts, the upgrade test from v0.55.0; the schemas are done: 75873dfb). |
| b | A: the docs (§3.5), then the code, the units, the module, the BSD files, the tests (§3.6). |
| c | B and C. |
| d | E. |
| e | D: the rule, the check, group 1, group 2, group 3 (one commit for each page or two). |
| f | The security round; the full check, `check-bsd`, `check-windows` (part E and the agent), `check-darwin`; the release. |

## 9. The design review

(The review of the design of parts A, C and E before the code; its findings and their answers come here.)

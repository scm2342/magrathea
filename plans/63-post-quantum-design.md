# 63 – Post-quantum cryptography: the design

Status: draft (2026-12-20), no release set. The owner approves the design before an implementation (question 522).
Questions 522 to 525 decided; questions 526 to 533 open (§12). ADR-0094 (Proposed).
This plan uses the inventory of plan 62 and its item numbers (PQ-01 to PQ-11).
It changes one decision of plan 58 (no pre-shared key, question 525). It does not change a decision of an Accepted
ADR.

## 1. Goal and scope

The goal: each part that Magrathea controls is safe against an attacker who records data now and has a quantum
computer later, and against an attacker who has a quantum computer while a key is trusted.

In scope (our code):

- the key agreement of TLS between Magrathea parts (PQ-05);
- the backup recipients (PQ-04);
- the credential key and each other sealed value in the state (PQ-02);
- a pre-shared key for the WireGuard bridge (PQ-03, question 525);
- all signatures in the formats of Magrathea: the root, the manifest chain, the node, vote, device and proposer
  keys, the tokens (PQ-07, PQ-08);
- the authentication of TLS between Magrathea parts (PQ-09);
- a second signature of the release files (PQ-10).

Not in scope, by decision or because a third party decides:

- **The Nebula handshake and the Nebula certificates (PQ-01, PQ-06).** Decision of question 524: we wait for the
  Nebula project. No patch for a pre-shared key and no own handshake. §9 gives the risk that stays.
- OIDC, passkeys, the public certificates, the Kubernetes tokens, the Android package signature, the package tools
  (PQ-11 and the external part of PQ-10).

Result: after this plan, the control plane and the stored secrets are safe. The traffic of the overlay is not. A
reader must not understand "Magrathea is post-quantum" from this plan.

## 2. Principles

1. **Hybrid in each place** (question 523). A key agreement uses a classical and a post-quantum algorithm together.
   A signature is valid only with a classical and a post-quantum signature. A fault in one algorithm, or in its
   code, does not make a part weaker than today.
2. **Each new format names its algorithm.** A public key has an algorithm value. A sealed value has a format byte.
   No new code gets an algorithm from the length of a key.
3. **No silent downgrade.** After its gate, a part refuses the classical form. An exception is a setting of the
   admin, and each frontend shows it.
4. **Each change of a rule of the state machine has a feature gate** (plan 23). All server nodes must have the
   release before the gate opens.
5. **The risks that stay are written down** (plan 39), and the user documentation tells them.

## 3. Algorithms

All primitives are in the standard library of Go 1.27.5. No new dependency.

| Use | Algorithm | Go package | Sizes |
|-----|-----------|------------|-------|
| Key agreement of TLS | X25519MLKEM768 | `crypto/tls` | – |
| Sealed values (encryption to a public key) | HPKE, base mode, with the KEM MLKEM768-X25519 (X-Wing), HKDF-SHA256 and ChaCha20-Poly1305 | `crypto/hpke` | Public key 1216 bytes; 1120 bytes more for each sealed value |
| Signatures | Ed25519 and ML-DSA-65, two signatures on one message | `crypto/ed25519`, `crypto/mldsa` | Public key 32 + 1952 bytes; signature 64 + 3309 bytes |
| Backups | The hybrid recipients of age (as today) | `filippo.io/age` | – |

Small technical defaults, decided by the agent:

- ML-DSA-65 and ML-KEM-768: the same security category (3) on the two sides. ML-DSA-87 makes each signature
  1300 bytes larger without a reason in the threat model.
- No composite signature algorithm. The hybrid rule is in the verifier: the list `Signed.signatures` has one
  signature for each key of the signer (§6.1). This uses the format that is there today.
- ML-DSA signs the same message as Ed25519 (`"magrathea/v1/" + purpose + 0x00 + body`), with an empty context and
  the randomized mode.
- A sealed value has the context in the HPKE `info`: `"magrathea/v1/seal/" + purpose`, the network ID and the IDs
  of the record. Today the receiver checks the IDs after the decryption; the new format binds them to the
  ciphertext.

## 4. Step A: key agreement and encryption (class K)

These items come first, because an attacker can record the data now.

### 4.1 TLS between Magrathea parts (PQ-05)

- One function in `internal/tlspin` makes each `tls.Config` of a connection where the two ends are Magrathea. It
  sets `MinVersion: TLS13` and `CurvePreferences: [X25519MLKEM768]`. A peer without the hybrid key agreement gets a
  handshake failure.
- Connections with this rule: agent, CLI and Android core to a server node; server node to server node; the reading
  of the manifests; `server join` and `rejoin`; edge replica to edge replica; server node to edge, if the edge is in
  the mode `acme` or `files`; the Kubernetes operator and proxy to a server node.
- Server node to an edge behind a reverse proxy (mode `proxy`): the proxy ends the TLS. The server node prefers the
  hybrid key agreement and records the result (below). A new setting of the edge target, `require_pq`, makes it
  mandatory; `admin edge show` shows the value.
- The public listener of the edge keeps TLS 1.2 as its minimum: browsers, IdPs and SCIM clients are external
  (question 528).
- Outbound connections to external services (IdP, webhooks, backup targets, syslog, OTLP, Kubernetes API): the
  client offers the hybrid key agreement first, as today. After each handshake it reads
  `ConnectionState().CurveID`. A new metric and the status of each target show "post-quantum: yes or no". An admin
  can then see which external service is classical. No connection fails because of it (question 528).
- Compatibility: an agent or a server node of an older release that cannot do the hybrid key agreement cannot
  connect. The gate is the minimum version of the network (plan 23): the admin sees the devices below it before the
  rule starts. The release notes tell the minimum release. Task before the implementation: find the Go version of
  each release that is in use, with a test (plan 62 §10).

### 4.2 Backups (PQ-04)

- The gate `check/pq-backup` becomes a base feature. The code path "gate closed, only X25519" goes away.
- A backup to an X25519 recipient: the automatic backup and `admin backup` refuse it and tell the command for new
  keys. This is a conflict of security with resilience (ADR-0002): a network that does not replace its keys gets no
  new backups. The default is the secure option. The admin can select the other one: the network setting
  `backup.allow_classic_recipients` (risk class critical) permits the old recipients, and each frontend shows a
  warning while it is on (question 529).
- The release notes and `admin backup show` tell the admin to delete the old backup files on the targets.
  Magrathea cannot delete objects with an object lock.

### 4.3 Sealed values: the credential key (PQ-02)

**The format.** A new package `internal/seal`:

- `seal.PublicKey{algorithm, key}` and a sealed value `0x02 || enc || ciphertext`. The byte `0x02` is the format
  "HPKE, MLKEM768-X25519, HKDF-SHA256, ChaCha20-Poly1305". A NaCl box of today has no such byte; the reader of an
  old value selects the old code only by the version of the record in the state, never by a guess.
- The private key is a seed of 32 bytes (the hybrid key of `crypto/hpke` comes from it).
- `Seal(pub, purpose, context, plaintext)` and `Open(priv, purpose, context, sealed)`.

**What changes:**

- The credential key of the network and the share key of each credential node become hybrid keys. The private
  credential key is sealed to each share key in the new format.
- The state: `networks.credential_pubkey`, `nodes.credential_share_pubkey` and `credential_key_shares` get the
  algorithm and the new size (a new schema version; the frozen schemas of plan 23). The protos get a
  `seal.PublicKey` field beside each 32-byte field.
- The credential-key statement of the voters (ADR-0078) names the hybrid key.
- All frontends seal to the hybrid key: the CLI, the TUI, the web GUI, MCP and the Android core use the same Go
  code.
- The key files `credential.key` and `credential-share.key` go into the encrypted key store (AES-256-GCM, as the
  keys of the signer). Today they are plain files.

**The change of a network in use** (gate `seal/hybrid`):

1. Each credential node makes a hybrid share key and proposes it, signed by its node key.
2. When all credential nodes have one, the leader starts a rotation of the credential key. This is the flow of
   `RotateCredentialKey` of today: a new key, sealed to each share key, and a new seal of each record.
3. The state machine then refuses a value in the old format. A frontend of an older release gets an error with
   the minimum release.
4. The old private key and the old shares are deleted from the state and from the key files.

**The old ciphertexts stay** in old Raft logs and snapshots until the next compaction, in old backups, and in each
copy that an attacker made before. A new seal does not protect a secret that was in such a copy. Thus:

- The state gets a mark `classical_exposure` for each secret that was sealed in the old format. The mark goes away
  only when a person replaces the secret.
- `magrathea admin security exposure` (and the same view in each frontend) lists the secrets with the mark, by
  kind, with the action for each:

  | Secret | Action | Who |
  |--------|--------|-----|
  | TOTP seed | Enroll TOTP again | The user; the admin can require it at the next login |
  | Password hash | Change the password | The user; only a risk for a weak password |
  | Recovery codes | Make new codes | The user |
  | IdP client secret | Make a new secret at the IdP and set it | The admin |
  | IdP refresh token | The server node asks for a new one at the next refresh; the IdP must revoke the old one | Automatic, if the IdP rotates refresh tokens; else a new login |
  | Webhook secret | Set a new secret at the receiver and in Magrathea | The admin |
  | Backup-target secret | Make a new access key at the storage service | The admin |

- The replacement is not mandatory. It is a decision of the admin how probable a copy from before is. The view
  gives the facts; a network setting can require the new TOTP enrollment for all users.

### 4.4 A pre-shared key for the WireGuard bridge (PQ-03, question 525)

- Each bridge gets a hybrid seal key (§4.3). The bridge host makes it and keeps the private key in the encrypted
  key store. The public key is in the state, in a statement that the device key of the host signs (as the bridge
  identity of ADR-0090).
- For each peer, the frontend on the computer of the user makes a pre-shared key of 32 random bytes. The frontend
  seals it to the seal key of the bridge. The state has only the sealed value. A server node cannot read it. This
  keeps the reason of the old decision of plan 58: no secret of the data path is readable in the state.
- The bridge opens the value and gives the key to the kernel (`WGPEER_A_PRESHARED_KEY`).
- The client gets the key in its configuration (`PresharedKey = …`), in the file and in the QR code that the
  frontend shows once. If the client made its own key pair, the frontend shows only the line with the pre-shared
  key.
- `wireguard rekey` of a peer makes a new pre-shared key too. `wireguard rekey` of a bridge: the bridge host seals
  the keys of its peers to its new seal key and proposes the new values, signed by its device key.
- The gate `wireguard/psk`. After it, a new peer needs a sealed pre-shared key. A peer from before stays without
  one until its next `rekey`; `wireguard peer list` shows "no pre-shared key" for it, and the confirmation limit of
  90 days (plan 58) ends a peer that nobody renews.
- MCP never makes a private key (plan 58), and the same rule applies to a pre-shared key. Thus MCP cannot make a
  peer after the gate (question 530).
- The limit: a pre-shared key protects the traffic only while the key is secret. A copy of the client
  configuration gives it to the attacker, as it gives the private key.

## 5. The order of the steps

| Step | Content | Why at this place |
|------|---------|-------------------|
| A | §4: TLS, backups, sealed values, the WireGuard key | Stops the collection of data. No change of the signature formats |
| B | §6: the signature layer, the manifest chain, all keys, the join descriptor | The largest change. Needs a design review (§11) |
| C | §7 and §8: the authentication of TLS, the release signature | Uses the keys of step B |
| D | The classical paths go away: the old box, the Ed25519-only verifiers, the 32-byte checks | After a network has no old release in use |

Each step is one release or more; the owner decides the releases (question 526). Each step has its gates. A
network in use needs no new start: §6.4 gives the way for the manifest chain.

## 6. Step B: signatures

### 6.1 The signature layer

- `enum Algorithm` gets `ALGORITHM_MLDSA65 = 3`.
- A new message `PublicKey{algorithm, key}` and a **key set**: `KeySet{repeated PublicKey keys}`. A principal (a
  root, a node, a voter, a device, a proposer) has one key set. A hybrid key set has an Ed25519 key and an
  ML-DSA-65 key. The Android device is the exception of question 527.
- **The rule of the verifier:** a signature of a principal on a message is valid only if each key of its key set
  has a valid signature on that message in `Signed.signatures`. One function does this check
  (`sign.VerifySet`). It replaces the 48 call sites that name `ALGORITHM_ED25519`.
- The key ID of a new key is the first 16 bytes of SHA-256 of the algorithm value and the key. The ID of a key
  set is the same hash of the key IDs in their order. Old Ed25519 keys keep their ID.
- `sign.Signer` becomes a signer of a key set. The signer process (ADR-0045) holds the ML-DSA keys of the node and
  of the voter; its RPCs get the algorithm. The key files get an ML-DSA seed beside the Ed25519 key, in the same
  encrypted key store.
- `MaxSignatures` stays 64 for each key; an object with 64 voters has 128 signatures. `MaxBodySize` stays.

### 6.2 The state and the protos

- Each column and each field with a public signing key gets a key set beside it: `nodes`, `devices`,
  `access_requests`, `tokens`, `proposers`, `issue_log_nodes`, the manifest nodes, the root.
- The checks of the schema change from "32 bytes" to "a valid key set" (the state machine checks the content; the
  schema checks only a maximum size).
- The frozen schemas and the upgrade test (plan 23) get the new version.

### 6.3 Size limits

- The header `Magrathea-Signature`: the limit goes from 512 to 8192 bytes. A hybrid signature is about 4.5 kB in
  base64. An ML-DSA-65 signature for each API request costs less than a millisecond on a server and some
  milliseconds on a phone **(not measured; a task of the implementation)**.
- **The join descriptor in a QR code.** A hybrid descriptor with a node certificate has four signatures, about
  13 kB. A QR code cannot hold it. The new text form `MGJ2:` has only: the network fingerprint (§6.4), the
  endpoints with their pins, the token, the end time. It has no signature. The device reads the manifest chain
  from an endpoint and verifies it against the fingerprint, as `server join` does today. The fingerprint is a hash,
  and a hash is safe. The link `/j#v2.…` has the same content. The file form keeps the full signed descriptor.
  The review checks what the signature of the descriptor protects today beyond the fingerprint
  (question 531).
- A manifest grows by about 5.3 kB for each node (a key set and a signature of the vote key). With 7 voters, a
  manifest has about 40 kB. An agent stores each version; the chain compaction of §6.4 limits the total.

### 6.4 The root and the manifest chain

- The root gets a key set: the Ed25519 key of today and a new ML-DSA-65 key. The file of the root key (age with a
  passphrase) holds the two seeds. `magrathea root upgrade` makes the new key and prints the new public key set.
  The texts `MGR1:`, `MGS1:` and `MGK1:` get a version 2 with the larger content; a person copies them as files.
- A new manifest format (`version_format = 2`): the root and each node have key sets; the TLS pins of §7.
- **The anchor manifest.** One manifest of the chain changes the format from 1 to 2. Two groups must sign it:
  the root or the voters of the previous manifest with their old Ed25519 keys (the old rule), and the same
  principals with their new key sets (the proof of possession). After the anchor, each version needs hybrid
  signatures.
- **The new fingerprint.** The network fingerprint version 2 is the SHA-256 of the body of the anchor manifest. A
  new invitation has only fingerprint 2. A new device, a new server node and a restore start the chain at the
  anchor, and never verify a manifest with only Ed25519 signatures. This closes the fork points of the old chain
  (plan 62, PQ-07).
- A device that joined before keeps its chain and adds the anchor by the old rule. From then on it pins the
  anchor: the agent stores "start at version N" and deletes the older files. An attacker with a quantum computer
  can no longer give it another chain from version 1.
- The same mechanism permits a later anchor (a compaction of a long chain). That is not part of this plan.
- A network that starts with the new release has format 2 and a hybrid root from version 1.

### 6.5 The keys of each role

| Role | Change | How a key in use changes |
|------|--------|--------------------------|
| Offline root | Key set (§6.4) | `root upgrade`, then the anchor manifest |
| Node key, vote key | Key set; the signer makes the ML-DSA keys | The rotation of today (`NextKeys`), with the proof of possession by all new keys; before the anchor manifest |
| Device signing key (Linux, macOS, Windows, BSD) | Key set; the ML-DSA seed in the key store of the agent | The agent of the new release rotates at once (`RotateDeviceKeys`, signed by the old key and by the new key set) |
| Device signing key (Android) | Question 527: P-256 in the hardware and ML-DSA in software | As above |
| Proposer token | The token `MGP2:` has one seed; the two keys come from it with two labels | A new token; the old one ends by its lifetime (at most 365 days) |
| Enrollment token proof | The two keys come from the token value with two labels | Tokens live 24 hours: no migration |
| Kubernetes operator session, proxy keys, service keys, bridge identity | Key sets | New at the next login or rotation |
| Edge replica identity | The ML-DSA key comes from the shared key with a new label (§7) | With the release |

- The gate `sign/hybrid` opens when all server nodes have the release. After it, the state machine accepts a key
  set for each role. A second gate, `sign/hybrid-only`, refuses an object without hybrid signatures; it opens when
  the anchor manifest is there and each device has a key set. `admin device list` shows the devices without one.
  A device that stays offline is the limit; the idle limit (plan 35) ends it.

### 6.6 Evidence from before

Change sets, approvals, node certificates and consent acceptances in the state have Ed25519 signatures. After a
quantum computer is available, such a signature alone proves nothing.

- With the anchor manifest, the voters sign a **history statement** with their key sets: the state hash of that
  checkpoint (the attestation of today, `internal/attest`) and the head of the audit chain. The statement is in
  the state and in each backup.
- A later reader can then show: this record was in the state at the time of the anchor, when Ed25519 was safe. The
  hybrid signature of the statement protects the old records.

## 7. Step C: the authentication of TLS between Magrathea parts (PQ-09)

X.509 has no hybrid signature in the standard library. The design keeps the hybrid rule with the signature layer
of Magrathea, because the verification of the chain is our code already (`tlspin.VerifyChain`).

- The pin of a node in the manifest stays a SHA-256 of a public key. It becomes the hash of the **key set** of the
  node (§6.1), not of a TLS key.
- The TLS key of each day is an ML-DSA-65 key. Its certificate has an extension with a `Signed` statement: "this
  TLS key is valid for node N until time T", signed by the key set of the node (Ed25519 and ML-DSA). The signer
  process makes it, as it makes the daily certificate today.
- The client verifies: the statement has valid signatures of the pinned key set, the time is valid, and the TLS
  handshake proves the possession of the TLS key.
- The certificate of 100 years and the cross-certificates go away. A rotation of the node key is a new manifest.
- The client certificate between server nodes follows the same rule.
- **The limit:** the proof of possession in the handshake uses only ML-DSA (TLS has one signature). The statement
  about the key is hybrid. An attacker must thus break ML-DSA, inside the 7 days of a TLS key, to be a server
  node in TLS. The signed requests and answers of the signature layer are a second control with the full hybrid
  rule. Plan 39 gets this as a risk that stays.
- **The second control is only for the integrity.** The signatures of the requests stop a false server node from
  changing the commands and the answers. They do not stop the disclosure: a false server node gets all that a client
  sends, for example the password and the TOTP code of a login, or the token of an enrollment. Thus the risk is
  larger than "a false answer" for these connections.
- **A later step (for the review):** a channel binding with the full key set. After the TLS 1.3 handshake, the
  server node signs the TLS exporter of the connection (`ConnectionState.ExportKeyingMaterial`, a fixed label,
  both roles in the signed data) with its key set, in the way of RFC 9261 (Exported Authenticators) and RFC 9266.
  The client checks this proof before it sends a request; 0-RTT stays off. The check goes into the dial step of
  the clients (`DialTLSContext`), not into each request: else a client sends a request before the proof. The
  first candidates are the connections with secrets: the login and the enrollment. The cost: one more round trip
  for each connection and a part of the protocol that is our own. Another project (Hotblack) selected this way for
  all its connections; this design keeps the ML-DSA key of §7 as the base.
- The edge replicas: the ML-DSA key of the TLS identity comes from the shared key (HMAC-SHA256 with a new label).
  The authentication is the shared symmetric key, as today.

## 8. Step C: the release signature (PQ-10)

- A second release key: ML-DSA-65, offline, beside the minisign key. `release sign` makes a second signature file
  for `SHA256SUMS` (`SHA256SUMS.mldsa`). The public key is in `release/`.
- `magrathea release verify <directory>` verifies the two signatures with the public keys in the binary. This
  helps a user who has a trusted binary of an older release. A first installation has the same problem as today:
  the user gets the public keys from the repository.
- A verification without Magrathea: OpenSSL 3.5 or later can verify an ML-DSA signature **(external, not
  verified)**. The installation page gives the command after a test.
- The self-update (plan 42 step g) is not built. Its design changes now: the agent verifies the two signatures.
  No release puts only an Ed25519 release key into the agents.
- Stays classical (external): the OpenPGP key of the apt and dnf repositories, the Android package signature,
  gitsign for the tags, the Homebrew and Scoop channels. The documentation tells the user that the check with
  `release verify` is the one that is safe against a quantum computer.

## 9. What stays open after this plan

| Item | Owner | The risk that stays | What we do |
|------|-------|---------------------|------------|
| Nebula handshake (PQ-01) | Nebula upstream | An attacker who records the packets of the overlay now reads them later | Wait (question 524). The documentation tells it. Applications with secrets use their own encryption that is safe against a quantum computer (current TLS 1.3, current SSH). The API of the server nodes in the overlay has the hybrid TLS of §4.1 |
| Nebula certificates (PQ-06) | Nebula upstream | An attacker with a quantum computer makes certificates for each identity of the overlay | Wait. The short lifetime of the certificates does not help: the attacker forges the signature of the CA |
| Unmanaged Nebula clients (plan 25) | Nebula upstream | As the two lines above | As above |
| Passkeys, IdP tokens, Kubernetes tokens | External | A forged login after a quantum computer is available | Follow the party. A local user can use a password with TOTP: these are symmetric |
| The certificate of the edge | External | A forged edge for browsers | Follow the public CAs |
| The device key in the Android hardware | External | Question 527 | – |
| The package signatures and the Android package | External | A forged package after a quantum computer is available | `release verify` (§8) |

**The trigger for PQ-01 and PQ-06:** a release of Nebula with a post-quantum handshake or certificate, or a public
design of it. Then a new plan adds it: the pinned Nebula, the `curve` rule of the state machine, the size of the
public key fields. Step B makes these fields ready: a host key gets an algorithm value at the same time as the
signing keys.

## 10. Tests (plan 14)

- Unit tests with known-answer vectors for `internal/seal` and for `sign.VerifySet`; a test that a signature with
  one of the two algorithms fails.
- Fuzz targets for each new parser: a sealed value, a key set, the text `MGJ2:`, the manifest format 2.
- FSM tests for each gate: closed (the old rule), open (both), the second gate (only hybrid).
- A test of the TLS configuration: a peer that offers only X25519 fails; the negotiated group is in the log.
- VM tests: the upgrade of a network from the last release (the rotation of the credential key, the anchor
  manifest, a device that joins before and one that joins after); `getting-started` with a hybrid network; the
  WireGuard bridge with a pre-shared key and a client without it (must fail).
- Level B on each platform for the new device keys; the Android instrumented test for the key of question 527.

## 11. Reviews

- The design of step B and of §7 gets a security review of the design before the implementation, as plans 59 to
  61 had.
- The construction of §4.3 (HPKE with a context) and of §6.1 (two signatures on one message) uses standard parts
  in a standard way. The anchor manifest (§6.4) and the TLS statement (§7) are our own constructions: the review
  looks at them first.
- The review of §7 also decides about the channel binding of §7 ("a later step"): not needed, only for the login
  and the enrollment, or for all connections between Magrathea parts. It looks at the disclosure to a false server
  node, not only at the integrity.
- ADR-0094 stays Proposed until the review and the answers of §12.

## 12. Open questions

The questions are in `plans/06-open-questions.md` with the recommendations.

- 526: the steps and their releases.
- 527: the signing key of an Android device.
- 528: TLS to external parties: prefer and show, or refuse.
- 529: backups to X25519 recipients: refuse by default, with a setting of the admin.
- 530: MCP and WireGuard peers after the gate.
- 531: the join text without a signature (`MGJ2:`).
- 532: the replacement of the secrets with the mark `classical_exposure`: a view, or mandatory.
- 533: ADR-0094.

## 13. Effort

The estimates of plan 62 §12.3, with the decisions of this plan. S is some days, M one to two weeks, L three weeks
or more.

| Part | Size |
|------|------|
| §4.1 TLS key agreement | S |
| §4.2 Backups | S |
| §4.3 Sealed values, the rotation, the exposure view in all frontends | M |
| §4.4 WireGuard pre-shared key | M |
| §6 Signatures: the layer, the state, the manifest chain, all roles, the join text, the frontends | L |
| §7 TLS authentication | M |
| §8 Release signature | S |
| Step D: the classical paths go away | S |
| The Nebula parts | Not planned (question 524) |

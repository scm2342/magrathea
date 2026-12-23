# 16 – Keys, signatures and wire formats

This document defines the keys, the signature format and the signed objects of Phase 1: requests, join
descriptors, the cluster manifest, change sets and approvals, and sessions. It implements ADR-0027. Refer to 02,
03, 11, 13 and 15.

## Rules

- **One encoding**: protobuf (`proto/magrathea/...`). Text forms use base64url (links), base45 (QR codes) or
  the `MGJ1:` text.
- **Sign the bytes, then parse.** A signed object is `{ body: bytes, signatures: [] }`. The receiver verifies
  the signatures over the exact `body` bytes, and then parses `body`. Protobuf has no canonical encoding; thus,
  nobody encodes again before a verification.
- **One algorithm**: Ed25519. (A keystore without Ed25519 uses P-256 ECDSA for the device signing key, refer to
  02; the signature records the algorithm.)
- **Domain separation**: each signature is over `"magrathea/v1/" + purpose + 0x00 + body`. Purposes:
  `request`, `raft-command`, `change-set`, `approval`, `descriptor`, `node-cert`, `manifest`, `session`,
  `rotate`, `debug-answer`, `enroll`, `credential`, `logout`, `raft-envelope`. A signature for one purpose is never
  valid for another purpose.
- **The seal of a Raft entry** (release 0.14, F08 and F20 of plan 30; feature gate `check/envelope-seal`): the node
  that submits an entry adds its ID (`submitter`), its time (`submitted_ms`) and its signature (purpose
  `raft-envelope`) over the deterministic encoding of the envelope without `submitter_signatures`. The state machine
  refuses an entry without a valid seal of an active node, the same seal twice (the digests of 24 hours, table
  `envelope_seen`), an entry more than 10 minutes before the newest time of the state, a node command of another
  node, a decision (a change set, an approval, an enrollment, a key rotation, a credential change) whose time is
  more than 10 minutes before the newest time, and a credential change a second time. The first entry
  (`InitNetwork`) has no seal. A compromised node can still push the newest time forward: then the honest entries
  are refused until the clocks reach it (a denial of service, as other actions of a compromised node).
- **Signature record**: `{ key_id, algorithm, signature }`. `key_id` is the first 16 bytes of SHA-256 of the
  public key.
- Each body has a `version` field. Receivers keep unknown fields.

## Keys

| Key | Type | Where | Use |
|-----|------|-------|-----|
| Device Nebula key | X25519 | device (agent state) | Nebula only (02) |
| Device signing key | Ed25519; P-256 ECDSA on Android (Keystore, 65 bytes uncompressed; feature `key/device-p256`, plan 28) | device (agent state; Android Keystore; later TPM) | requests, approvals and change sets of the user on this device, key rotation, debug answers |
| Node Nebula key | X25519 | node | Nebula of the node |
| Node key (identity key, ADR-0048) | Ed25519 | node | Raft commands of the node, join descriptors, sessions, manifest signatures (voters; from F11d the vote key), TLS identity (the pins are its SPKI hash; from release 0.14 it signs a TLS key of 7 days, a new one each day, for the clients that announce `magrathea-tls-chain/1`; older clients get its self-signed certificate) |
| Node CA key | Ed25519 (Nebula CA) | node | signs Nebula certificates (02) |
| Offline root key | Ed25519 | offline (file with a passphrase; later a hardware key) | signs manifests and node certificates (06, question 5) |
| Credential key | X25519 (sealed box) | credential nodes only (07) | encrypts credential records in the replicated state |

Users have no own key. A user acts through a device: the device signing key signs, and the session binds the
user to the device (13).

## Signed request (agent and frontends → server)

Each API call has the HTTP header `Magrathea-Signature` with `key_id`, `ts` (ms), `nonce` (16 random bytes),
`node` (ID of the target node) and `sig`. The signed text (purpose `request`) is:

```
method \n path \n node \n ts \n hex(nonce) \n hex(os_user) \n hex(sha256(request body))
```

- `os_user` (header field `o`, base64url, at most 64 bytes) is the operating-system user of a local frontend
  (13); the agent itself uses an empty value. A session is valid only with the same `os_user`.

- The server refuses `ts` outside ±5 minutes, a `node` that is not itself, and a nonce that it saw for this key
  in the last 10 minutes (02, ADR-0027).
- Clock correction (Phase 1 step 9h): the agent signs `ts` with the time of the node, not with its own clock. It
  takes the difference from the HTTP header `Date` of each answer of the node (also of a refusal; TLS with pins,
  thus only the node sets it; a difference of less than 2 s is ignored). Thus, a device with a clock error of
  30 minutes still renews (08). The first request after a start can fail; the next one uses the time of the node.
  The node checks each request as before. The agent still warns about the clock difference (18).
- Through Nebula, the server also compares the Nebula IP and certificate of the peer with the device of `key_id`.

## Enrollment request (03)

```
EnrollRequest { token, body: Signed{ EnrollBody, signature [ device signing key, "enroll" ] } }
EnrollBody    { version, network_fingerprint, token_hash, device_name, platform, nebula_pubkey, signing_pubkey,
                time }
```

- The signature is the proof of possession of the signing key. The body contains the key; the node parses the
  body once to find the key, and uses the content only after the signature is valid.
- `token_hash` binds the proof to the token; `network_fingerprint` binds it to the network; `time` must be within
  ±5 minutes. The Nebula key (X25519) can not sign; Nebula itself proves its possession at the handshake.
- **The proof of the token** (release 0.14, F21 of plan 30; feature gate `check/token-proof`): the key from the
  token value is Ed25519 with the seed SHA-256(`"magrathea/v1/token-proof" 0x00 token`) (`joindesc.TokenProofKey`).
  `CreateToken.proof_pubkey` has its public key; the client of 0.14 sends `EnrollRequest { token_hash, token_proof,
  body }` (`token_proof`: the signature of the same body bytes, purpose `enroll-token`), never the value. The node
  passes the body and the proof in `EnrollDevice { enroll_body, token_proof }`; the state machine checks them for a
  token with a proof key (the same token, name, keys; the time within the clock difference). With the gate, each
  new token needs a proof key; before it, a token with one is refused (an older node refuses the unknown field). A
  token without a proof key (an older one, and the owner token of `server init`, which its node makes) still
  enrolls until it expires.

## Join descriptor (03)

```
Descriptor { version, network_name, network_fingerprint, endpoints[], pins[], token, oidc_display,
             expires, issuer_node_id, token_hash }
SignedDescriptor { body, signatures[ node key, purpose "descriptor" ], node_cert?, token }
NodeCert { body: { node_id, node_pubkey, network_fingerprint, not_after }, signature [ root, "node-cert" ] }
```

- `network_fingerprint` = SHA-256 of the body of the first manifest (version 1). It is the trust anchor (03).
- From release 0.14 (F21 of plan 30), the node signs only `token_hash`; the value is in `SignedDescriptor.token`,
  outside the signature (`MakeJoinDescriptorRequest { token_hash }`: the client adds the value). The client checks
  the value against the hash. A node thus never sees a token value. An older descriptor (the value in the signed
  body) still verifies; an agent before 0.14 can not use a new one.
- `pins` = SHA-256 of the SPKI of the TLS keys of the nodes (without root), or of the root key (with root; the
  node TLS certificates then carry a `NodeCert`).
- `node_cert` is present when the network has an offline root (question 65). Then the client verifies the
  organization before the enrollment.
- **Verification before the enrollment** (Phase 1 step 7a, `internal/joindesc`): the client reads the endpoints,
  the pins and the fingerprint from the descriptor without trust, and gets the manifest chain from an endpoint
  (`EnrollService.GetNetworkManifests`, without a signature; TLS with the pins). Version 1 must match the
  fingerprint. The issuer must be a node of the current manifest, and its node key must have signed the
  descriptor. With a root, the `NodeCert` must be signed by the root of the manifest, for the issuer node and its
  key, and not expired. Only then does the client show the confirmation screen and send the token.
- Phase 1: the pins are always the SPKI hashes of the TLS keys of the nodes, also with a root (one node). The pin
  of the root key (TLS certificates with a `NodeCert`) comes with more nodes (Phase 3). The `NodeCert` of a node
  is valid as long as its CA.
- Encodings: join link `https://<host>/j#v1.<base64url(SignedDescriptor)>`; QR code and file (`.mgjoin`):
  `MGJ1:<base45(SignedDescriptor)>`. The file contains the same text as the QR code. (Plan 13 said CBOR; one
  encoding is simpler.)

## Cluster manifest (02, ADR-0027)

```
Manifest { version, network_id, prev_hash, created, root_pubkey?, nodes[ { id, name, role, api_pubkey,
           tls_spki, ca_certificate, endpoints[], next_ca_certificate?, vote_pubkey? } ], removed_ca_fingerprints[] }
SignedManifest { body, signatures[] }
```

The agent accepts a new manifest when all these are true:
1. `version` is higher than the version that the agent has, and `prev_hash` is the SHA-256 of the body of a
   manifest in its chain.
2. If the previous manifest has `root_pubkey`: the root signed it. Else: a majority of the voters of the
   previous manifest signed it (a network with one voter: that voter).
3. Version 1 only: SHA-256 of its body is the `network_fingerprint` of the join descriptor.

- A network without a root can **add** a root later: a manifest, signed by the voter majority, sets
  `root_pubkey`. After that, each manifest needs the root. A root cannot be removed without the root.
- From release 0.14 (ADR-0044, F10): a manifest with a new `root_pubkey` needs the signature of the new root too
  (the proof of the key): a rotation is signed by the old and the new root, the first root by the voters and the
  root. Only the operation `SetRoot` (42, critical, an owner) changes the root; `magrathea admin root set`.
- The CA bundle of the Nebula configuration comes from `nodes[].ca_certificate`. Removed CAs stay in
  `removed_ca_fingerprints` for one lifetime L (08). From release 0.14, the agent takes it from its verified chain,
  not from the bundle of a node (F09 of plan 30).
- `vote_pubkey` (release 0.14, ADR-0048, feature `key/vote`): only the vote key of a voter counts for the next
  manifest; a voter without it votes with its `api_pubkey`. A voter signs each manifest with both keys, so that
  the agents before release 0.14 (they count the `api_pubkey`) still follow the chain. The freshness statements
  are signed by the `api_pubkey`.
- `next_ca_certificate` (release 0.14, ADR-0047): the next CA of a node during its rotation; the CA bundle has both
  CAs of each node. Only the node command `ProposeCARotation` (with `SignCARotation` of the voters, or the
  operation `ApproveCARotation` (44) with the root) changes the CAs of a node: the next CA becomes the current one,
  the new CA the next one, and the CA that leaves must have expired.
- `config_agreement_off` (release 0.14, ADR-0043): the agents apply a new configuration without the agreement of a
  second node. Only the operation `SetConfigAgreement` changes it; for each manifest operation, the FSM compares
  each field of the new manifest with the current one and its edit.
- **Freshness statement** (release 0.14, ADR-0043, question 149): `ManifestFreshness { version = 1,
  network_fingerprint, manifest_version, time_ms }`, purpose `manifest-freshness`; `time_ms` is the start of an
  hour. One body, the signatures of more than half of the voters of `manifest_version`. A voter signs only for
  its network, its newest manifest and a whole hour within 2 hours of its clock. The nodes collect the signatures
  on the cluster connection (ALPN `magrathea-fresh/1`: the request is the body, the answer the signed body of the
  node, or an empty frame) and give the newest valid statement in `GetManifestsResponse.freshness`.

## Change sets and approvals (11)

```
ChangeSet { version, id, network_id, base_revision, operations[], author_user_id, created, expires, origin }
Approval  { version, change_set_hash, base_revision, effects_hash, decision (approve, reject), user_id,
            time, webauthn_assertion? }
Release 0.40 (plan 43 §8): ChangeSet + { proposer_id, document_hash, document_types[] } (a proposer: author_user_id
is empty); Approval + { proposer_id } (only the withdrawal of a proposer); ProposeChangeSet version 3 (the document);
the proposer token `MGP1:` + base64url(ProposerToken { version, network_id, network_fingerprint, targets[], proposer_id,
seed }).
ApplyChangeSet (Raft) { change_set: { body, author signature "change-set" },
                        approvals: [ { body, signature "approval" } ] }
```

The envelope signer is the author. The leader sets `time_ms` in `ApplyChangeSet`. `FSM.Apply` checks, in this
order (Phase 1 checks 1, 2 and the roles of the author; refer to 15):
1. Each signature belongs to the device signing key of an **active device of the signing user**, at this log
   index.
2. `change_set_hash` and `base_revision` of each approval match. A rebase makes the approvals invalid (11).
3. The compiler calculates the effects at `base_revision`; their hash must be `effects_hash`. Thus, the compiler
   must be deterministic and versioned. A compiler change is a new command version.
4. The roles of the approvers satisfy the risk class (11).
5. `webauthn_assertion` (if present) is verified with the passkey public key in the state.

**Step-up** with a passkey is in the approval, and each node verifies it. Step-up with a password or TOTP can be
verified only by a credential node (07, question 41):
- A node without credentials forwards the step-up check of an approval to a credential node, as it forwards
  logins. The result is not in the log.
- A TOTP code for a step-up uses the same replay protection as a login (`RecordTOTPSteps`, question 53). The
  accepted risk of question 53 also applies: during a partition, a code that an attacker saw can be used one more
  time on a different credential node in the same 30-second step.
- A compromised credential node has all TOTP seeds (07). It can thus make valid TOTP codes for each user. A TOTP
  step-up protects against a stolen session, but **not** against a compromised credential node. Only a passkey
  step-up does, because each node verifies it and the private key stays with the user.
- The device signature of the approver is always necessary, and each node verifies it. A compromised node cannot
  make it.
- Passkeys come with the local web GUI (Phase 6; questions 33 and 34). Until then, step-up is password + TOTP.
  Refer to question 69.
- The admin selects the permitted authentication methods (13). Without `totp`, the state contains no TOTP seeds,
  and this risk does not exist.

## Sessions (13)

```
Session { version, session_id, user_id, device_id, os_user, issuer_node_id, issued, expires, auth (password,
          totp, webauthn, oidc), step_up_until }
SignedSession { body, signature [ node key, "session" ] }
```

- Each node accepts a session that a node of the current manifest signed, if it is not in `SessionRevocation`.
- Each request with a session also has the request signature of the device of `device_id`, and the agent puts
  `os_user` into it (13). A stolen session without the device key is useless.

### Phase 1 (step 8a)

- **Session header** `Magrathea-Session: base64url(Signed Session)`. The server accepts it when: an active node
  signed it (purpose `session`), the device and the `os_user` of the request signature are the ones of the
  session, it is not expired, not in `SessionRevocation`, and the user is active. Lifetime 12 hours; a login sets
  the step-up for 10 minutes (`StepUp` renews it).
- **Login** (`AuthService.Login`, a signed request of an active device): password and TOTP, or password and a
  recovery code. Only a node with the credential key can check it.
- **Credential change** (`CredentialChange`, purpose `credential`, signed by the device): the client makes the
  records and encrypts them to the credential key (`AuthService.GetCredentialKey`; NaCl sealed box of
  `CredentialSecret`, bound to the user ID and the credential ID). The password hash is argon2id (t=3, 64 MiB,
  4 threads; weaker parameters are refused). TOTP: RFC 6238, SHA-1, 6 digits, 30 s, ±1 step; a new seed needs a
  confirmation code. Recovery codes: 10 codes of 80 bits, SHA-256. The credential node checks the content, then
  the leader adds the time (`SetOwnCredential`). The change contains the session as the step-up proof; the FSM
  verifies the node signature of the session. The first credentials of an invited user need no session, but a
  password and TOTP.
- **The credential key** (release 0.38, ADR-0078, S-157): the client takes the key only from its agent (the call
  `GetCredentialKey` of the agent socket). The agent asks a credential node (`AuthService.GetCredentialKey`: the key
  and the newest `CredentialKeyStatement` of the voters) and checks the statement: purpose `credential-key`, the node
  keys of more than half of the voters of the manifest version of the statement (a newer version: the agent verifies
  the newer manifests first), the network fingerprint, and an age of at most 3 hours. A voter signs the statement
  (cluster ALPN `magrathea-credkey/1`, as the freshness statement) only with the key of its state
  (`networks.credential_pubkey`: `RecordCredentialKey`, node command 58, once; `RotateCredentialKey` sets the new key
  and needs the old key of the state; the gate `check/credential-key`) and not while a new key is due.
- **Logout** (`SessionRevocation`, purpose `logout`, signed by the device): the leader adds the time
  (`RevokeSession`).

## Reports and sessions of an admin (65, ADR-0096)

```
DeviceReport { version_hash, seq, level (identified | anonymous), health, services[], peer_kinds, peers[] }
AdminSessionStatement { version, network_fingerprint, manifest_version, device_id, start_ms, until_ms, scopes[],
                        mcp, grant_hash, time_ms }   signed by the voters, purpose "admin-session"
```

- The agent sends its reports in the long-poll (`WatchConfigRequest.reports`), only after the node set `reports` in
  its response. The request signature of the device covers them. A report has no free text: only numbers,
  enumerations and IDs. The node checks each report against the version that the device accepted (`version_hash`).
- The node commands `REPORT_WINDOW` (67) and `REPORT_READ` (68) carry the closed windows of the statistics and the
  read tickets. The identified values stay in the local store of each node; the client asks each node with the
  ticket (`GetDeviceReports`).
- `AdminSessionStatement`: more than half of the voters sign it (cluster ALPN `magrathea-adminsess/1`), each hour
  again; `until_ms` is the largest int64 for a session without an end. The agent answers in a session of an admin
  under a debug grant of the generator version 3 only with a statement of at most 3 hours.

## Key rotation (02)

`RotateDeviceKeys { device_id, key_epoch, new_nebula_pubkey, new_signing_pubkey, time }`, signed by the **old**
and the **new** signing key (purpose `rotate`). `key_epoch` increases by one. A node forwards it as a Raft
command.

Phase 1 step 9d (technical defaults):
- `AgentService.RotateKeys`: a signed request with the old key. The node adds the time (Raft `RotateDeviceKeys
  { rotation, time_ms }`, envelope signer = the device ID) and returns certificates for the new Nebula key. The
  rotation has the rate limit of the renewal.
- The FSM checks: the device is active, pending or quarantined; `key_epoch` = the current epoch + 1 (thus no
  replay); the time is within ±5 minutes of the node time; both signatures; the new keys are not in use and the
  new signing key is not the old key. The device keeps its ID, name and addresses.
- Each issue log entry has the `key_epoch` of the device. The blocklist has the certificates of older epochs
  that are not expired.
- The agent rotates when its keys are older than `ConfigBundle.key_rotation_ms`: the `key_rotation` of the
  profile, or 12 months (02). A failed rotation does not stop the renewal.
- Crash safety: the agent writes the new keys and the epoch to `keys/next/` before the request. If the answer is
  lost, the next step tries a renewal with the new key; if the node knows it, the agent completes the rotation.
  At the start, the agent completes a rotation that stopped while it moved the keys.
- Nebula gets the new key and certificate with a reload (no restart; the VM test e2e-basic checks it).

## Backup file (ADR-0046, plan 44 §3.7)

Format 2 (release 0.37): `"MGBACKUP2\n"`, the length of the signed header (4 bytes, big endian), the header
(`Signed`, purpose `backup-file`, signed by the API key of the node that made the file), then the age data (the message
`magrathea.backup.v1.Backup`, encrypted to the recipients). The header `magrathea.backup.v1.FileHeader` has the network
fingerprint, the node, the time, the revision, the indexes, the state hash of the checkpoint, the attestations of the
voters, the manifest chain from version 1, the SHA-256 and the size of the age data, and the recipients.
`backup.VerifyFile` checks it without the age key; `backup.Open` also checks that the content has the values of the
header. Format 1 (release 0.14 to 0.36) is the age data alone; the restore reads both.

## Phase 1 scope change

The offline root (question 5: on by default) moves from Phase 3 to Phase 1. Manifests exist from the first
`server init`, and a network that starts without a root and adds it later needs the transition above. Making the
root at `server init` is simpler and matches the default.

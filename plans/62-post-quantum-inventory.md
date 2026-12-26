# 62 – Post-quantum cryptography: the inventory

Status: investigation (2026-12-20), at commit `cfb91534` (`main` after release 0.51). No decision, no release.
This document lists each place where Magrathea, the patched Nebula and the release chain use cryptography that a
quantum computer can break. It does not give the design of the change: that is plan 63.
A summary in simple words, with the attack surface and the effort of a change, is in §12.
Related: plan 16 (keys and wire formats), plan 39 (the threat model; its only quantum row is the backup),
question 457 (post-quantum backup keys, release 0.46).

## 1. Scope and method

- In scope: the Go code in `internal/`, `cmd/` and `mobile/`, the Kotlin code in `android/`, the protobuf files in
  `proto/`, the patched Nebula 1.12.0 in `third_party/nebula`, the release tools in `nix/` and `release/`.
- Not in scope: tests, `gen/`, `spikes/`, the worktrees.
- Method: a search for each import of an asymmetric primitive, then a read of each role of a key. The statements
  come from the code. A statement about software outside the repository has the mark **(external)**. A statement
  that nobody read in the code has the mark **(not verified)**.
- Go is 1.27.5 (`go.mod:3`). Its standard library has `crypto/mlkem`, `crypto/mldsa` and `crypto/hpke`, the hybrid
  key exchanges in `crypto/tls` and ML-DSA in `crypto/x509`. Thus the primitives are available without a new
  dependency.

## 2. Classes

Each item has one class. The class tells how urgent the item is.

| Class | Meaning | When does the attack start |
|-------|---------|----------------------------|
| **K** | Key agreement or public-key encryption (X25519, P-256 ECDH, NaCl box) | Now: the attacker records the ciphertext today and decrypts it when a quantum computer is available ("store now, decrypt later") |
| **S** | Signature (Ed25519, ECDSA, RSA) | Only when a quantum computer is available while the verifier still trusts the key. A change before that day is sufficient |
| **3P** | A third party selects the algorithm (IdP, browser, authenticator, public CA, Kubernetes, Android, package tools) | Magrathea can only follow |
| **OK** | Symmetric cryptography or a hash with 256 bits, or already hybrid | Not a finding; listed in §9 |

## 3. Summary

The table has the items in the order of their weight. "Owner" tells who can make the change: our code
(Magrathea), Nebula upstream (a change needs a patch of our copy of Nebula), or an external party (§12).

| ID | Item | Class | Owner | Why it is important | What limits a change |
|----|------|-------|-------|---------------------|----------------------|
| PQ-01 | Nebula handshake: Noise IX with X25519, no pre-shared key | K | Nebula upstream | All traffic of the overlay. A recorded handshake gives the session keys later | Upstream Nebula: no PQ pattern, no PSK option |
| PQ-02 | Credential key: NaCl sealed box (X25519) in the replicated state | K | Our code | TOTP seeds, IdP client secrets and refresh tokens, webhook secrets, backup-target secrets. The ciphertext is on each server node and in each backup | Own format, but without a version; 32-byte keys in protos, schema and all frontends |
| PQ-03 | WireGuard bridge: Curve25519, no pre-shared key | K | External (the WireGuard protocol); the path for a PSK is our code | The traffic between a WireGuard client and the bridge | The WireGuard protocol **(external)**; plan 58 refuses a PSK in the state |
| PQ-04 | Backups to X25519 age recipients of a network from before 0.46, or with a closed gate | K | Our code | The full state, off-site | Only a warning tells the admin to replace them |
| PQ-05 | TLS 1.2 fallback and old peers | K | Our code for our parts; external for other peers | The Go default is hybrid; a peer without it gets classical ECDHE | Peers; `MinVersion: TLS12` on the edge and on the outbound clients |
| PQ-06 | Nebula certificates: Ed25519 CA, X25519 host key in the certificate | S | Nebula upstream; our code fixes the choice | A forged CA signature gives each identity and each group of the overlay | Upstream Nebula: the `curve` value fixes the signature algorithm |
| PQ-07 | Offline root key and the manifest chain: Ed25519 | S | Our code | The trust anchor. A client verifies the chain from version 1, thus each old key stays a possible fork point | Own format; 32-byte keys; no re-anchor of the chain |
| PQ-08 | Node keys, vote keys, device keys, proposer keys, token proof keys: Ed25519 (P-256 on Android) | S | Our code; external for the Android Keystore | All authentication and all approvals of the control plane | Own format; hard-coded algorithm at 48 call sites; size limits (§8) |
| PQ-09 | TLS authentication between Magrathea parts: Ed25519 certificates with a pin | S | Our code | Server authentication of the API and of Raft | Own code, typed to Ed25519 |
| PQ-10 | Release chain: minisign, OpenPGP repository key, APK key, gitsign | S / 3P | External | A forged release | The tools have no PQ mode **(external)** |
| PQ-11 | OIDC, WebAuthn, ACME and web PKI, Kubernetes tokens | 3P | External | Logins, the edge certificate, the operator | The third party |

## 4. Class K: key agreement and encryption

### PQ-01 Nebula handshake (the data plane)

- Pattern: Noise IX, the only enabled pattern (`third_party/nebula/handshake/patterns.go:27`).
- No pre-shared key. The name of the subtype is `HandshakeIXPSK0`, but the key is empty and no option of the
  configuration sets it: `PresharedKey: []byte{}, PresharedKeyPlacement: 0` (`handshake/credential.go:45-46`).
- The DH function follows the curve of the certificate: `noise.DH25519`, or P-256 (`pki.go:287-311`).
  Magrathea fixes Curve25519 (PQ-06).
- Cipher and hash: AES-256-GCM (the Nebula default; Magrathea sets no `cipher`) and SHA-256. The suite is
  `Noise_IX_25519_AESGCM_SHA256`. The alternative is ChaCha20-Poly1305. Both are class OK.
- The session keys come from four DH results (ee, es, se, ss). All four are classical. Thus the forward secrecy
  holds only against a classical attacker.
- No rekey of a tunnel. A new handshake makes a new tunnel when the certificate changes or after 2^34 messages
  (`connection_state.go:20`, `connection_manager.go`). With the operational certificates of about 32 hours, a new
  handshake occurs about each 8 hours **(not verified end to end)**.
- What depends on it: all traffic between devices, the lighthouse messages, the relays, the overlay DNS,
  `overlayproxy`, the Kubernetes proxy and the services of a device. These parts have no second layer.
  The API of the server nodes and the traffic between the server nodes have TLS 1.3 in the tunnel (PQ-05).
- Upstream state: no PQ code. Two comments name a later pattern: "revisit when XX/pqIX lands"
  (`handshake/machine.go:227`, `:447`).
- Limits: the wire format has no negotiation of a KEM; the agility point is the one-byte subtype of the header.
  A PSK or a hybrid pattern needs a change of Nebula (upstream, or a patch in `third_party/patches`, ADR-0040).
  All peers of a network must have the change. Unmanaged clients (plan 25, Mobile Nebula) use upstream Nebula.

### PQ-02 Credential key of the network

- Primitive: NaCl anonymous sealed box, X25519 with XSalsa20-Poly1305
  (`internal/credential/credential.go:171-205`: `box.GenerateKey`, `box.SealAnonymous`).
- Encrypted to it, by the frontends and by the server nodes, and stored in the replicated state:
  - the credential records: the Argon2id password hash, the TOTP seed, the hashes of the recovery codes, the passkey
    data (`internal/admin/auth.go`, `internal/admin/passkeys.go`);
  - the client secrets of the IdPs and the refresh tokens (`internal/admin/oidc.go`, `internal/server/oidc.go`,
    `internal/server/refresher.go`);
  - the secrets and the URLs of the webhooks (`internal/admin/webhook.go`);
  - the secrets of the backup targets: the S3 secret key, the WebDAV password (`internal/admin/backup.go`);
  - short-lived data: the secret part of an OIDC challenge (10 minutes), web codes.
- The private key is also in the state. Each credential node has an X25519 share key, and the private credential
  key is sealed to it with the same box (`internal/server/nodes.go:595`, `:724`; the table `credential_key_shares`).
  Thus one broken share key, or the public credential key itself, gives all records.
- Where the ciphertext is: `state.db`, the Raft log and the snapshots on each server node (also on the nodes that
  are not credential nodes; the state is not encrypted at rest), and each backup below the age layer. A holder of
  a backup key reads the public key and all ciphertexts in the clear state.
- How long the data is sensitive: a TOTP seed, an S3 key, an IdP client secret and a refresh token are valid until
  a person or the IdP replaces them. This can be years. A password hash permits an offline search.
- Rotation: only when a credential node goes away (`RotateCredentialKey`, `internal/server/nodes.go:662`). The
  rotation seals the records again. The old ciphertexts stay in old Raft logs, snapshots and backups. No rotation
  of the share keys **(not verified)**.
- Limits: the sealed data has no version and no algorithm byte. The keys are `*[32]byte` in the code, 32 bytes in
  the schema (`internal/store/schema_state.go:341`, `:344`) and in the protos. All frontends seal to the key, also
  the Android core. A change needs a feature gate and a new seal of all records.
- The key files `keys/credential.key` and `keys/credential-share.key` are encrypted at rest (release 0.56, ADR-0100,
  S-571): AES-256-GCM with the wrapping key `server-key` of the server process (`internal/servernode/keyfiles.go`).
  This is a classical symmetric layer; the sealed box of the records stays as described above.

### PQ-03 WireGuard bridge

- Keys: Curve25519 for the bridge (`internal/wgbridge/host.go:97`) and for each peer
  (`internal/wgconf/wgconf.go:42-48`). The kernel does the protocol (Noise IK, ChaCha20-Poly1305, BLAKE2s)
  **(external)**.
- No pre-shared key, by decision: "No preshared key: it would go through the state to the bridge"
  (`plans/58-wireguard-bridge.md:66`). The netlink code has no `WGPEER_A_PRESHARED_KEY`
  (`internal/wgbridge/runner/genl_linux.go:47-66`), and `wgconf.Config` has no field for it.
- What depends on it: the traffic between the WireGuard client and the bridge. Behind the bridge, the traffic uses
  Nebula (PQ-01).
- Limits: WireGuard has only Curve25519. Its PSK slot is its only protection against a quantum computer
  **(external)**. A PSK is a symmetric secret for each peer: it needs a path that does not show it to the server
  nodes, or the decision of plan 58 changes. Public keys are 32 bytes in the state
  (`internal/fsm/wireguard.go:1009`).

### PQ-04 Backups with X25519 recipients

- State of release 0.46 (question 457): with the open gate `check/pq-backup`, a new setting accepts only hybrid
  recipients, ML-KEM-768 with X25519 (`age1pq1…`; `internal/fsm/backup.go:27-42`). This part is class OK.
- Still classical:
  - the X25519 recipients of a network from before the gate. They continue to work; only `agekey.ClassicWarning`
    tells the admin (`internal/agekey/agekey.go:30-37`, `:51-56`);
  - a cluster with a closed gate (one server node of an older release): it accepts only X25519 recipients
    (`internal/fsm/backup.go:37-41`);
  - the old backup files on the targets. The retention on S3 is a rule of the bucket, not of Magrathea.
- The inner layer of each backup is PQ-02, also below a hybrid age layer.

### PQ-05 Key exchange of TLS

- No `tls.Config` in the tree sets `CurvePreferences` or `CipherSuites`, and no build sets `GODEBUG`. Thus the Go
  defaults apply: `X25519MLKEM768` first, then the other hybrids, then the classical curves
  (`crypto/tls/defaults.go` of Go 1.27.5). Two current Magrathea binaries with TLS 1.3 use a hybrid key exchange.
- Class OK, with TLS 1.3 as the minimum and both ends a current Magrathea binary:
  - the API and the cluster listener of a server node (`internal/tlspin/tlspin.go:317-327`,
    `internal/cluster/cluster.go:81-82`, `:202-210`): the enrollment, the signed requests, Raft and the snapshots;
  - the agent that reads the manifests (`internal/agent/rediscover.go:38`), `server join` and `rejoin`
    (`internal/servernode/join.go:174`, `recover.go:202`);
  - the edge replicas between each other (`internal/edge/peer.go:109-120`, `:458`).
- Classical is possible, because the minimum is TLS 1.2 or the peer is not Magrathea:
  - the public listener and the relay listener of the edge (`internal/edge/edge.go:934`, `:960`): browsers, IdPs,
    SCIM clients. In the mode `proxy`, the reverse proxy decides;
  - a server node to the edge (`internal/server/edgerelay.go:76-90`);
  - the webhooks and the backup targets (`internal/egress/egress.go:84`), the IdP (`internal/server/oidc.go:136-146`),
    the Kubernetes API (`internal/k8sapi/client.go:58`), syslog over TLS (`internal/auditexport/syslog.go:59-70`),
    OTLP (`internal/tracing/trace.go:150-154`), ACME.
- A peer that is an older Magrathea binary built with Go before 1.24 has only X25519 **(not verified: which Go
  built the old releases)**. Nothing refuses a classical key exchange: no control makes the hybrid mandatory.
- Sensitive data on the paths with a possible classical exchange: the SCIM bodies and the bearer token, the OIDC
  codes and tokens, the client secret of an IdP, the events of the webhooks and of the audit export. The backups
  have their own encryption (PQ-04).

## 5. Class S: signatures in the formats of Magrathea and Nebula

### PQ-06 Nebula certificates

- Two algorithms only: `Curve_CURVE25519` (Ed25519 signature, X25519 host key) and `Curve_P256` (ECDSA with
  SHA-256, P-256 host key) (`third_party/nebula/cert/cert.go:190-191`, `cert/cert_v2.asn1:6-9`,
  `cert/sign.go:49-73`).
- One `curve` value fixes the DH function and the signature algorithm together. There is no field for a signature
  algorithm and no place for a second signature. A Nebula that does not know the value refuses the certificate
  (`ErrUnknownCurve`). Thus a new value breaks each older Nebula.
- The container is not the limit: the public key and the signature of a v2 certificate are OCTET STRINGs of
  variable length, and a certificate can have 65536 bytes (`cert/cert_v2.go:44`).
- The choices of Magrathea are fixed in code and in the replicated state: v2 and Curve25519
  (`internal/pki/pki.go:60-71`, `:93`; "not a self-signed v2 Curve25519 CA", `internal/fsm/init.go:233-235`).
- Lifetimes: a CA for each server node, 2 years, with the next CA 180 days before the end
  (`internal/server/init.go:31`, `internal/server/carotation.go:63`). Host certificates: about 32 hours
  (operational), 90 days (bootstrap, unmanaged devices), 30 days (node certificate, services).
- The host public key is 32 bytes in each format: `len(req.PublicKey) != 32` (`internal/pki/pki.go:143`), the
  fields `nebula_pubkey` in `raft.proto`, `sign.proto`, `enroll.proto` and `k8s.proto`, the schema, and the checks in
  the FSM and in the signer (`internal/signer/guard.go:531`).
- The fingerprint and the issuer are SHA-256 (class OK).
- PKCS#11 in Nebula has only P-256 and needs cgo; Magrathea does not use it.

### PQ-07 Offline root key and manifest chain

- The root key is Ed25519 (`cmd/magrathea/root.go:155`, `internal/rootkey`, `internal/rootsign`). It signs the
  manifests, the node certificates, the break-glass approvals and the restore. It has no end of life. A change of
  the root needs the signature of the old root (`internal/admin/nodes.go:264`).
- The manifest chain (`internal/manifest/manifest.go`): version 1 has a pin by its SHA-256 (the network
  fingerprint). The root of the previous manifest, or a majority of the previous vote keys, signs each next
  version. A client verifies the chain from version 1.
- Result: each old signature stays necessary, and each old root key and vote key stays a point where an attacker
  with a quantum computer can make a fork for a client that starts at that version (a new device, `server join`,
  a restore). The chain has no checkpoint and no new anchor.
- Limits: `Manifest.root_pubkey`, `ManifestNode.api_pubkey` and `vote_pubkey` are bytes without an algorithm, with
  a check for 32 bytes (`manifest.go:215`, `:225-228`, `internal/fsm/nodes.go:309`,
  `internal/servernode/restore.go:252`, `internal/rootsign/rootsign.go:46`). The manifest has a `version_format`.
- The file of the root key uses a passphrase (age with scrypt): class OK. No QR code or paper format for the root.

### PQ-08 The other keys of the control plane

All use the common layer `internal/sign` (§8). All are class S.

| Key | Algorithm | Signs | Lifetime and rotation | Where the key is |
|-----|-----------|-------|-----------------------|------------------|
| Node key (`api_pubkey`) | Ed25519 | Raft commands, sessions (12 h), join descriptors, freshness and attestation statements, credential-key statements, edge bundles and relay requests, backup headers, the issue log, challenges | Rotation by command, 30 days of overlap; only a warning after 2 years (`internal/server/nodekeys.go:25`) | The signer process; AES-256-GCM file with a key from a systemd credential |
| Vote key | Ed25519 | Manifests, node keys, entitlements (30 days) | As the node key | As the node key |
| Device signing key | Ed25519; ECDSA P-256 on Android | Each API request, the enrollment proof, change sets and approvals of the user, consent acceptances, debug sessions, the rotation | Automatic, 365 days (`internal/server/issue.go:27`) | File or sealed file; the Android Keystore (hardware, P-256 only **(external)**) |
| Proposer token (CI) | Ed25519 seed in the token `MGP1:` | Change sets and approvals of a proposer | 90 days, at most 365 | A secret of the CI system |
| Enrollment token proof | Ed25519, the seed is SHA-256 of the token (`internal/joindesc/joindesc.go:84-88`) | The enrollment | 24 hours for an invitation | Derived; the public key is in the state |
| Kubernetes operator session | Ed25519, new for each login | The requests of the operator | 1 hour | Memory |
| Kubernetes proxy, device services | Ed25519 and an X25519 Nebula key | Requests; Nebula identity | As a device | A Kubernetes Secret; files |
| Edge peer identity | Ed25519 from HMAC-SHA256 of the shared key (`internal/edge/peer.go:74-81`) | Only the TLS identity; the authentication is the shared symmetric key | No end | Derived |

- Signatures that stay in the replicated state, the Raft log and the backups: `manifests`, `manifest_signatures`,
  `change_sets`, `change_set_approvals`, `ca_rotations`, `key_rotation_signatures`, `node_certs`,
  `entitlement_signatures` (`internal/store/schema_state.go`). The approvals and the consent acceptances are
  evidence: a later reader cannot trust an Ed25519 signature from the time after a quantum computer is available.
- The audit chain is not a finding: it is a SHA-256 hash chain without signatures (`internal/auditchain`).

### PQ-09 Authentication of TLS between Magrathea parts

- The identity of a server node is an Ed25519 key in a self-signed certificate of 100 years. The trust is the
  SHA-256 of its SPKI in the signed manifest. A daily Ed25519 TLS key has a certificate of at most 7 days from the
  identity key (`internal/tlspin/tlspin.go:30-56`, `:175-221`).
- The verification is own code (`VerifyChain`, `tlspin.go:105-135`) behind `InsecureSkipVerify`. The pin is a hash
  and does not depend on the algorithm. But the types are Ed25519: `Pin`, `CertKeys.Leaf(pub ed25519.PublicKey)`,
  the RPCs of the signer.
- A server node authenticates to another server node with the 100-year certificate as a client certificate
  (`internal/cluster/cluster.go:150-163`).
- An attacker with a quantum computer and a place in the path can be a server node for a client. The signed
  requests and the signed answers (PQ-08) are the second control, with the same algorithm.

## 6. Class 3P: a third party selects the algorithm

| Item | Algorithm today | Who decides | Where |
|------|-----------------|-------------|-------|
| ID tokens and logout tokens of an IdP | RS256/384/512, ES256/384/512, PS256/384/512, EdDSA: the list of go-oidc; Magrathea sets no list | The IdP and go-oidc | `internal/server/oidc.go:606`, `internal/server/refresher.go:331`, `internal/server/edgerelay.go:480` |
| Passkeys (WebAuthn) | The default list of the library: ES256 to PS512, EdDSA. The library can verify ML-DSA on Go 1.27, but no call asks for it | Authenticators and browsers | `internal/server/webauthn.go:83`, `internal/fsm/passkeyassert.go:104-109` |
| Certificate of the edge | ECDSA P-256 or RSA from ACME (account key ECDSA P-256), or the files of the admin | The public CA and the browsers | `internal/edge/edge.go:1007`, `:1026-1038` |
| Kubernetes ServiceAccount tokens | RS256 (RSA 2048 or more) and ES256 only | The Kubernetes API server | `internal/k8stoken/token.go:169-178` |
| CA certificate as an attachment (plan 60) | Reads ECDSA P-256/P-384, Ed25519, RSA 2048 or more; the list is fixed in code | Magrathea reads; browsers and operating systems use it | `internal/cacert/cacert.go:90-100`, `:282-320` |
| HTTPS for Kubernetes Service names (plan 59) | No code in Magrathea: cert-manager with a private CA | The admin | `plans/59-kubernetes-names-and-https.md` |
| Server certificates of IdPs, S3, WebDAV, webhooks, syslog, OTLP | Web PKI | The operator of each service | §4, PQ-05 |
| Device signing key on Android | ECDSA P-256 in the Keystore, StrongBox if available | Android: the Keystore has no PQ signature **(external)** | `android/app/src/main/java/io/github/scm2342/magrathea/KeystorePlatform.kt:28-51` |

No DNSSEC, no TSIG and no SSH in Magrathea. The debug SSH server of Nebula is off: the typed configuration has no
section for it (`internal/nebulacfg`).

## 7. The release chain (PQ-10)

All items are signatures. Nothing in the release chain is encrypted.

| Item | Algorithm | Who verifies | Lifetime | Limit |
|------|-----------|--------------|----------|-------|
| Release files, `SHA256SUMS`, SBOMs, the digests of the images | minisign: Ed25519 (`release/minisign.pub`, `nix/release-tool.sh:377`) | The user by hand; `release publish` | One offline key, no end | minisign has no PQ mode **(external)** |
| apt and dnf repository metadata | OpenPGP ed25519 (`release/repo-key.asc`, `nix/repo-sign.sh`) | apt and dnf | No end | Support of PQ keys in gpg, apt and rpm **(external)** |
| deb, rpm and apk packages | No signature of their own; SHA-256 in the signed metadata | – | – | – |
| Android APK | ECDSA P-256 (`nix/release-tool.sh:305`) | Android at each installation and update | 10000 days | The APK signature schemes **(external)**; a new key is a new app for the users |
| Git tags | gitsign (sigstore): a short-lived certificate **(external: ECDSA)** | `release sign` | One signature | sigstore |
| Container images on ghcr.io | No signature; the SHA-256 digest is in the minisign-signed files | The admin sets the digest; the Helm chart needs it | – | – |
| Homebrew tap, Scoop bucket | SHA-256 in the formula or the manifest | brew, scoop | – | The trust is the GitHub account and HTTPS |
| Self-update (plan 42 step g) | Not built. The plan: the agent verifies the minisign signature with a key in the binary | – | – | It would put Ed25519 into each agent: decide the algorithm before the build |
| Build inputs: `flake.lock`, `vendorHash`, `go.sum`, the Gradle wrapper, the vulnerability database | SHA-256 only | Nix, Go, Gradle | – | Not a finding |

The binaries for macOS and Windows have no signature of Apple or Microsoft. If they get one later, it is RSA or
ECDSA of that platform.

## 8. Limits in the formats of Magrathea

These limits apply to PQ-02 and PQ-06 to PQ-09. They are the main cost of a change in Magrathea.
For comparison **(external, FIPS 203 to 205)**: an ML-DSA-65 public key has 1952 bytes and a signature 3309 bytes;
an ML-KEM-768 public key has 1184 bytes and a ciphertext 1088 bytes; an Ed25519 signature has 64 bytes.

- What is there already (`proto/magrathea/sign/v1/sign.proto:8-25`, `internal/sign/sign.go`):
  - `Signature` has an `Algorithm` value (Ed25519, ECDSA P-256) and a signature of variable length;
  - `Signed` has a list of signatures, thus two signatures with two algorithms for one body are possible;
  - two algorithms are live for device keys (Ed25519, P-256);
  - some objects have a version (`Manifest.version_format`, `RootRequest`, `ProposerToken`, `Descriptor`).
- What is missing:
  - A public key in a proto or in the state is bytes without an algorithm. The device key gets its algorithm from
    its length: 65 bytes is P-256, else Ed25519 (`internal/sign/device.go`).
  - 48 lines outside the tests name `ALGORITHM_ED25519` for a verifier (`fsm`, `server`, `signer`, `manifest`,
    `backup`, `joindesc`, `edge`, `agent`).
  - The checks of the schema fix the sizes (`internal/store/schema_state.go`): `nodes.api_pubkey` 32 (line 56),
    `devices.nebula_pubkey` 32 (166), `devices.signing_pubkey` 32 or 65 (167, 530), `credential_share_pubkey` 32
    (341), `credential_pubkey` 32 (344), `tokens.proof_pubkey` 32 (558), `issue_log_nodes.api_pubkey` 32 (759),
    `access_requests` 32 and 32 or 65 (918, 919), `proposers.public_key` 32 (1212).
  - The key ID is the first 16 bytes of the SHA-256 of the public key and does not include the algorithm
    (`sign.go:96-113`).
  - The key files accept only Ed25519 in PKCS#8 (`internal/signer/local.go:106-129`). The RPCs of the signer have
    no algorithm (`proto/…/signer.proto`).
- Size limits:
  - the header `Magrathea-Signature` of a signed request: at most 512 bytes (`internal/sign/request.go:33`). It has
    an algorithm field, but an ML-DSA signature is larger than the limit;
  - the join descriptor as a text for a QR code: at most 8192 characters (`internal/joindesc/joindesc.go:30`). It
    has one or two signatures today. PQ signatures make the QR code much larger;
  - `MaxSignatures = 64` for each object (`sign.go:84`): a manifest with many voters grows by about 3 kB for each
    ML-DSA-65 signature;
  - the Nebula handshake puts the certificate into one UDP packet **(not verified: the limit of the packet size
    with a PQ public key and a PQ signature in the certificate)**.
- Each change of a rule in the FSM needs a feature gate (plan 23), because all server nodes must apply the same
  rule.

## 9. Not a finding (class OK)

- The key files of the signer and of the agent: AES-256-GCM, the key from a systemd credential
  (`internal/keystore/keystore.go`). On Windows, DPAPI protects that key (`internal/dpapi`). On Android, an AES-GCM
  key of the Keystore wraps the Nebula key. On macOS, OpenBSD and FreeBSD the keys are files.
  A TPM seals the systemd credential with an RSA or ECC key in the chip **(external)**: no ciphertext leaves the
  host.
- The file of the root key: age with scrypt and a passphrase.
- Passwords: Argon2id (3 passes, 64 MiB, 4 threads). Recovery codes, token hashes, SCIM tokens: SHA-256 of random
  values. Sessions of the local GUI: random cookies.
- HMAC-SHA256: the webhooks, AWS SigV4, the shared key of the edge replicas. PKCE with S256.
- SHA-256: the network fingerprint, the pins of TLS keys, the Nebula fingerprints, the audit chain, the document
  hashes. A quantum computer halves the strength of a preimage search, which is still sufficient with 256 bits. The
  key ID of 16 bytes is only a lookup value; the verifier always uses the full key.
- Weak hashes without a security function: HMAC-SHA1 in TOTP (RFC 6238), SHA-1 for the SID of a Windows service,
  MD5 for the `Content-MD5` header of S3.
- The symmetric part of each tunnel: AES-256-GCM in Nebula, ChaCha20-Poly1305 in WireGuard.
- Already hybrid: the backups to `age1pq1…` recipients; TLS 1.3 between two current Magrathea binaries.

## 10. Points that are not verified

- The key size of AES-GCM in `flynn/noise` 1.1.0 (32 bytes) comes from knowledge of the library, not from this
  tree.
- The Go version of each old release (for PQ-05), and whether an old agent or server node in a network negotiates
  only X25519.
- Whether `x509.CreateCertificate` of Go 1.27.5 signs with an ML-DSA key (the constants are in `crypto/x509`).
- The rotation of the share keys of the credential nodes.
- Whether a consent acceptance is stored with its signature, or only verified.
- The TLS client of the Kubernetes operator and proxy to the server nodes (assumed: the pinned client).
- All **(external)** statements: the PQ state of minisign, OpenPGP tools, the APK signature schemes, the Android
  Keystore, sigstore, WireGuard and upstream Nebula. Check them again when the design starts.

## 11. What the inventory shows

- Three items are open to "store now, decrypt later" today and have no control: the Nebula handshake (PQ-01), the
  credential key (PQ-02) and the WireGuard bridge (PQ-03). PQ-02 is fully in the hands of Magrathea. PQ-01 and
  PQ-03 depend on other projects; a pre-shared key is the only lever that the two protocols can have without a
  new handshake.
- The control plane has a hybrid key exchange already where both ends are Magrathea, but nothing makes it
  mandatory, and the edge and the outbound clients accept TLS 1.2.
- All signatures are classical. The formats of Magrathea have the start of algorithm agility (the `Algorithm`
  value, the list of signatures), but the public keys, the schema, the size limits and the manifest chain do not.
- Some parts cannot change now, because a third party decides: Android device keys in hardware, the APK key,
  passkeys, IdPs, the public CAs, Kubernetes tokens, the package tools, unmanaged Nebula clients.

## 12. Summary for readers who are not cryptographers

The column "Owner" in the tables tells who can make the change:

- **Our code:** Magrathea. We can change it without another project.
- **Nebula upstream:** the Nebula project. We can change it only with a patch in our copy of Nebula, which then
  is not compatible with the original.
- **External:** another party (a protocol, a tool, a platform or a service). We can only wait, or add our own
  control beside it.

### 12.1 The problem in simple words

Magrathea and Nebula use two kinds of cryptography.

- **Locks with a shared secret** (AES, ChaCha20, SHA-256). A quantum computer does not break them. They stay safe.
- **Locks with a public key.** They do two jobs:
  - *Key agreement:* two computers that never met agree on a secret through the internet.
  - *Signatures:* a computer proves who it is, or proves that it approved something.

A large quantum computer can calculate the private key from the public key. Then the two jobs fail.
No public information shows that such a computer exists today. Nobody knows the date when one will exist.

The two jobs fail in different ways:

- **Key agreement fails backwards in time.** An attacker can record encrypted data today and keep it. When the
  attacker gets a quantum computer, the attacker decrypts the recorded data. Thus the damage starts today, for
  each secret that is still important on that later day.
- **Signatures fail only from that day on.** An attacker cannot use a quantum computer of the future to log in
  today. A change before that day is sufficient. But the change must be complete before that day.

### 12.2 How vulnerable are we today

Today, an attacker without a quantum computer gets no advantage. All parts are safe against the computers of today.
The risk is the recorded data, and the time that a full change needs.

**What an attacker can collect today, and read later:**

| What the attacker does today | What the attacker reads later | Item | Owner |
|------------------------------|-------------------------------|------|-------|
| Records the encrypted packets between two devices of the overlay (at an internet provider, in a WLAN, at a data center) | All traffic of the overlay from that time, if the applications in the overlay have no protection of their own | PQ-01 | Nebula upstream |
| Records the packets between a WireGuard client and its bridge | The traffic of that client | PQ-03 | External (the WireGuard protocol) |
| Gets one copy of the state: the disk of one server node, a disk image, or a decrypted backup | The second-factor seeds (TOTP) of the users and the secrets for the login providers (IdPs). The secrets of the webhooks and the access keys of the backup storage. Also material to guess passwords | PQ-02 | Our code |
| Copies an encrypted backup of a network that still uses the old type of backup key | The full state of the network: users, devices, rules, the audit log, and the secrets of the line above | PQ-04 | Our code |
| Records the HTTPS traffic of the edge with an old client or an old proxy | Login codes and the data of the user provisioning (SCIM) | PQ-05 | External (the other end of the connection) |

Two facts decrease the risk:

- Many applications in the overlay have their own encryption (HTTPS, SSH). Its strength against a quantum computer
  depends on each application, not on Magrathea.
- The traffic between two current Magrathea programs (agent, server node, edge) has a key agreement that is safe
  against a quantum computer already. The backups of a network that started with release 0.46 or later also have it.

One fact increases the risk:

- The copy of the state is the worst case. The attacker needs no network position, only one file. The secrets in
  it stay valid for years if nobody replaces them. A person who has a backup key today has this file legitimately.

**What an attacker with a quantum computer can do on that later day, if nothing changes:**

| What the attacker can do | Item | Owner |
|--------------------------|------|-------|
| Make certificates for the overlay. The attacker can then be each device and each group, and the firewall rules give no protection | PQ-06 | Nebula upstream |
| Be a server node, the offline root, an admin or a device for the control plane. The attacker can then approve changes, add devices and change the rules | PQ-07, PQ-08, PQ-09 | Our code |
| Sign a false release that the tools of the users accept | PQ-10 | External (minisign, OpenPGP, Android, sigstore) |
| Log in as a user through a passkey or a login provider, if those parties did not change | PQ-11 | External |

**The conclusion:** the confidentiality of the overlay traffic and of the stored secrets has a risk now, because
an attacker can record data now. The control of the network (who can log in, approve and sign) has no risk now.
It needs a complete change before a quantum computer exists.

### 12.3 The effort

The estimates assume that the owner permits a breaking change. That is: a new network, and new keys for all devices
and server nodes. No compatibility with older releases or with upstream Nebula clients is necessary.
The estimates are approximate. They come from the inventory, not from a design.

| Size | Meaning |
|------|---------|
| S | Some days. One area of the code. |
| M | One to two weeks. Formats, state and all frontends change. |
| L | Three weeks or more. A change of a protocol, with a security review of the design. |
| – | No work for us now: the external party must change first. |

| Work | Items | Owner | Size | What it includes | What stays open |
|------|-------|-------|------|------------------|-----------------|
| Make the safe key agreement mandatory for TLS between Magrathea parts. Refuse TLS 1.2 where both ends are ours | PQ-05 | Our code | S | A fixed list of key agreements, TLS 1.3 on the relay path, tests | External: browsers, login providers and storage services select their own TLS |
| Refuse the old type of backup key | PQ-04 | Our code | S | Take the old path and the gate out of the code | The admin must delete the old backup files |
| New encryption for the secrets in the state | PQ-02 | Our code | M | A new sealed format with a version and a hybrid key (classical and post-quantum together). The format changes in the state, the protos, all frontends and the Android core | After the change, the users and admins must replace the secrets that were in old copies: TOTP seeds, provider secrets, storage keys |
| A pre-shared key for the WireGuard bridge | PQ-03 | Our code (the protocol is external and has the slot for the key) | S to M | A secret for each client, in the client configuration and the QR code. The bridge gets it in a sealed form (this needs the format of the line above) | Changes a decision of plan 58 |
| Nebula: a shared secret in the handshake (first step) | PQ-01 | Nebula upstream (our patch) and our code (the distribution of the secret) | M | A patch of our Nebula. The secret comes from the server nodes with the configuration and changes regularly | Protects only against an attacker who was never a member of the network. A member, or a stolen device, knows the secret |
| Nebula: a post-quantum key agreement in the handshake (full step) | PQ-01 | Nebula upstream (our patch) | L | A new handshake pattern with ML-KEM in our Nebula, larger handshake packets, tests on all platforms | We keep a fork of the Nebula protocol until upstream has its own. A review by cryptographers is necessary |
| Signatures of the control plane: two signatures (classical and post-quantum) on each object | PQ-07, PQ-08 | Our code | L | An algorithm for each public key. Changes of the state schema, the 48 fixed call sites, the signer and the key files. Larger limits for the request header and the QR code. A new start of the manifest chain | External: the hardware key store of Android has only classical keys. The choice is a post-quantum key in software or a classical key in hardware |
| Certificates for TLS between Magrathea parts | PQ-09 | Our code | M | Post-quantum identity keys of the server nodes. Easier after the line above | Depends on the support in the Go standard library (not verified) |
| Nebula certificates with a post-quantum signature | PQ-06 | Nebula upstream (our patch) and our code (the CA, the state rules) | L | A new certificate type in our Nebula, a larger certificate in the handshake | The same fork as the handshake. Unmanaged Nebula clients cannot join |
| Release files: a second, post-quantum signature that `magrathea` can verify | PQ-10 | Our code (an added control) | S to M | A new release key, a verify command, the release tool | External: the package tools, the Android package signature and the git tags stay classical |
| Passkeys, login providers, public certificates, Kubernetes tokens, the Android package | PQ-10, PQ-11 | External | – | Follow each party when it changes | – |

**The sum by owner:**

- **Our code:** about two months of work in total, without the reviews (the lines with S and M, and the L line of
  the signatures).
- **Nebula upstream:** the three lines with a patch of Nebula are the largest and the most uncertain part. They
  change a security protocol that another project owns. With them, our Nebula is a fork.
- **External:** no work now. These parts stay classical until each party changes.

**A possible order,** from the inventory only:

1. The lines for PQ-05, PQ-04 and PQ-02. They stop the collection of data that Magrathea controls fully.
2. The shared secret for Nebula and for the WireGuard bridge. This is a partial protection for the traffic, at a
   moderate cost.
3. The signatures of the control plane, then the certificates for TLS.
4. The post-quantum handshake and the certificates of Nebula, together with the upstream project if possible.

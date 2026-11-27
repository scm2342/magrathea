# 25 – Unmanaged Nebula clients (release 0.9)

A device with a plain Nebula (Mobile Nebula on a phone, a router, the Nebula CLI on macOS or Windows) joins the
network without the agent. The rules come from ADR-0036, ADR-0014 (security does not depend on the client) and
ADR-0002 (a conflict of security and ease of use is written down).

## Decisions (questions 111 to 115)

- 111: only behind a gate of the network, off by default.
- 112: the lifetime of the certificate: default 30 days, at most 90 days.
- 113: the admin enters the public key (IDEA-0012: a token flow later).
- 114: both ways (below), and a `nebula.yml` for the Nebula CLI.
- 115: release 0.9, before Phase 5; Phase 5 starts with 0.10.

## The two ways

| | Way 1: the device makes the key (recommended) | Way 2: the CLI of the admin makes the key |
|-|-----------------------------------------------|-------------------------------------------|
| Mobile Nebula | new site, manual: "Share Public Key" (`device.pub`); then scan the certificate and the CA as QR codes (or paste them, or a file); enter the lighthouse and the firewall | new site "from file": one YAML file with all parts |
| Nebula CLI | `nebula-cert keygen` on the device; Magrathea writes `nebula.yml` with `pki.key` as a path | `nebula.yml` with the key inline |
| The private key | never leaves the device | is made on the device of the admin and goes to the device as a file (mode 0600); the conflict of ADR-0036 |
| Renewal | a new certificate for the same public key: scan it | a new file (a new certificate for the same key; the CLI keeps no key) |

The server nodes never make or see a private key: in way 2, the CLI makes it on the device of the admin and sends
only the public key.

## Design

- **Gate**: the network setting `unmanaged_max_lifetime` (0: off; else 1 to 90 days). The operation
  `SetUnmanagedClients` turns it on or off: risk class critical (an exception from ADR-0007).
- **Device**: the operation `AddUnmanagedDevice` (the name, the owner: a user or a profile, the Nebula public key,
  the lifetime): risk class high. The FSM gives it the overlay addresses of the pool, the state `active`, and a
  signing key that has no private half (derived from the device ID, so that the FSM is deterministic): an
  unmanaged device can never make signed requests, log in or call the agent API.
- **Certificate**: the operation `AuthorizeUnmanagedCertificate` (the device, the lifetime): risk class high,
  thus step-up and four-eyes. It opens a window of 1 hour. In the window, the RPC `IssueUnmanagedCertificate` of
  each node issues the operational certificate for the public key of the device, with the lifetime of the
  authorization (at most the gate and the time to the end of the CA). The node records it in the issue log, as
  each certificate, and writes an audit event. The comparison with the state (question 99) uses the lifetime of the
  authorization as the limit.
- **Answer of the RPC**: the certificate, the CA bundle (the CAs of the active nodes), the lighthouses (overlay
  address and endpoints), the compiled firewall of the device, its unsafe routes, and its certificate name. The
  CLI makes the outputs of the two ways from it.
- **Unchanged**: the policy and the compiler treat it as each device; the other hosts enforce the policy
  (ADR-0014); a revocation puts its certificates on the blocklist of all managed hosts.
- From release 0.14 (F42 of plan 30): the managed hosts also block the older certificates of the device after a
  newer one, and a certificate with a group that the device no longer has; the review warns about it.
- **Views**: the device list, the TUI, MCP (`list_devices`, `list_certificate_expiry`) and the review mark it as
  unmanaged, with the end of its certificate; the review of each certificate says that it is long-lived.
- **CLI**: `magrathea admin unmanaged add -name <device> (-user <login> | -profile <name>) (-pubkey <file> |
  -make-key) [-lifetime 30d] [-out <dir>]`, and `magrathea admin unmanaged renew <device>`. With `-pubkey`: the QR
  codes and the text of the certificate and the CA, the lighthouses and the firewall as text, and in `-out` the
  files `ca.crt`, `host.crt` and `nebula.yml`. With `-make-key` (needs `-out`): the key `<device>.key` and a
  `nebula.yml` with the key inline (mode 0600), also for the import "from file" of Mobile Nebula; a warning that the
  key left the device. `renew -key <file>` puts the key into `nebula.yml` again. `magrathea admin unmanaged gate
  <days>d|off` sets the gate. When the change set waits for four-eyes, `magrathea admin unmanaged issue <device>`
  gets the certificate after the approval, in the window.

## Known limits

- No overlay DNS, no settings, no exit node selection on the device (only fixed unsafe routes).
- The device does not get the blocklist of other revocations, and its firewall does not follow the policy
  (ADR-0036).
- After a change of the server nodes, the admin exports the CA bundle and the lighthouses again.
- Android allows one VPN at a time: on a phone, either another Nebula site or this one is active.

## Steps of 0.9

- 0.9a: the gate, `AddUnmanagedDevice`, `AuthorizeUnmanagedCertificate`, `IssueUnmanagedCertificate`, the issue log
  and the comparison, the risk classes. Done: operations 32 to 34 (feature-gated), migration 8 (the column
  `unmanaged_max_lifetime_ms` of the network, the table `unmanaged_devices`), the review warnings, the undo (the gate;
  `AddUnmanagedDevice` reverts to a revocation), the mark in `ListDevices` (`unmanaged_lifetime_ms`). The RPC takes
  the firewall, the unsafe routes, the CA bundle and the lighthouses from the configuration bundle that the node
  compiles for the device.
- 0.9b: the CLI (both ways, QR codes, `nebula.yml`), the marks in the views, MCP. Done: `admin unmanaged
  gate|add|renew|issue`; the RPC also gives the blocklist (into `pki.blocklist`); the mark "unmanaged" in the device
  list, the TUI and MCP (`list_devices`, `list_certificate_expiry`). The device list shows the end of the
  certificate after the replication of the issue log.
- 0.9c: the VM test `unmanaged` (a plain Nebula from nixpkgs with the files of both ways reaches a managed device
  under the policy; a revocation blocks it on the managed side), the documentation, release 0.9.0. Done: the VM
  test (also: the renewal gives the new firewall; the policy applies on the managed side). It found that Nebula
  before 1.12 refuses a rule without a port: the RPC writes `port: any` into the ICMP rules. The plain Nebula on
  Linux uses the interface `tun0` (no `tun.dev` in `nebula.yml`).

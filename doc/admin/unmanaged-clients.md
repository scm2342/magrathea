# Unmanaged Nebula clients

An unmanaged device has a plain Nebula, without the agent: Mobile Nebula on a phone (also on iOS), a router, the
Nebula CLI. The policy treats it as each device, and the other hosts enforce the policy. But the device does not
change by itself: it does not get new revocations, new server nodes or changes of its firewall, and its
certificate does not renew. Thus, the network must allow it first (a gate), and its certificates have a short
lifetime (ADR-0036). The design is in [plan 25](../../plans/25-unmanaged-clients.md).

```sh
magrathea admin unmanaged gate 90d          # critical: allow unmanaged devices, certificates of at most 90 days
magrathea admin unmanaged add -name simon -user alice -pubkey device.pub -out simon   # high; -lifetime 30d
magrathea admin unmanaged renew -out simon simon                                      # before the end
magrathea admin unmanaged gate off
```

- Way 1 (recommended): the device makes its key. In Mobile Nebula, make a new site, open "Certificate" and share
  the public key (`device.pub`). After `add`, scan the QR codes of the certificate and the CA bundle (or paste the
  text), and enter the lighthouses and the firewall that the command shows. For the Nebula CLI, make the key with
  `nebula-cert keygen` and use `nebula.yml` of `-out` (it reads the key from `/etc/nebula/host.key`).
- Way 2: `-make-key` (with `-out`) makes the key on your device and writes `<name>.key` and a `nebula.yml` with the
  key inline (mode 0600). Import the file into Mobile Nebula ("from file") or use it with the Nebula CLI. Then
  remove the files from your device: the key left the device (ADR-0036). For a renewal, give the key again:
  `magrathea admin unmanaged renew -key simon/simon.key -out simon simon`.
- Each certificate needs `add` or `renew`: high risk, thus step-up and, with a second admin, four-eyes. After the
  approval, the nodes issue it in the next hour: `magrathea admin unmanaged issue [-key <file>] -out <dir> <name>`.
- `magrathea admin device list`, the TUI and MCP mark the device as "unmanaged". `magrathea admin device revoke`
  blocks it on all managed hosts.
- From release 0.14, a renewal blocks the older certificate of the device, and a certificate with a group that the
  device no longer has goes on the blocklist of all managed hosts (the review warns about it): renew the device
  after it loses a group.
- No overlay DNS, no client settings and no exit node selection on the device; only the fixed unsafe routes of its
  `route:` rules.
- After a change of the server nodes, renew the device: the CA bundle and the lighthouses changed.
- The steps in Mobile Nebula are not tested. The VM test `unmanaged` uses the Nebula CLI of nixpkgs (1.10) with the
  files of both ways: the policy, the renewal and a revocation.

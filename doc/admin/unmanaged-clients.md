# Unmanaged devices (a plain Nebula)

An unmanaged device has a plain Nebula without the agent: Mobile Nebula on a phone (also on iOS), a router, or the
Nebula CLI. The policy applies to it as to each device, and the other hosts enforce the policy. But the device does
not change by itself: it gets no new revocations, server nodes or firewall changes, and its certificate does not
renew. Thus the network must allow unmanaged devices first (a gate), and their certificates have a short lifetime.

The web GUI has the same functions in Advanced, **Unmanaged devices**.

## Add an unmanaged device

You need: the role owner or admin. Each certificate (`create`, `renew`) has the risk class high: it needs a step-up
and, with a second owner or admin, the approval of the second one.

1. Allow unmanaged devices once (critical). The value is the longest lifetime of their certificates:

   ```sh
   magrathea admin unmanaged gate 90d
   ```

2. Get the public key of the device. In Mobile Nebula, make a new site, open "Certificate" and share the public key
   (`device.pub`). For the Nebula CLI, make the key with `nebula-cert keygen`.
3. Make the certificate (high; `-lifetime 30d` sets a shorter lifetime):

   ```sh
   magrathea admin unmanaged create -name simon -user alice -pubkey device.pub -out simon
   ```

4. When the change waits for the approval of a second admin: after the approval, get the certificate in the next hour:

   ```sh
   magrathea admin unmanaged issue -out simon simon
   ```

5. Put the files on the device. In Mobile Nebula, scan the QR codes of the certificate and the CA bundle (or paste the
   text), and enter the lighthouses and the firewall that the command shows. For the Nebula CLI, use `nebula.yml` of
   `-out` (it reads the key from `/etc/nebula/host.key`).

Check: `magrathea admin device list` (also the TUI and MCP) marks the device as "unmanaged".

### Make the key on your device

`-make-key` (with `-out`) makes the key on your device instead of on the unmanaged device. It writes `<name>.key` and
a `nebula.yml` with the key inline (mode 0600). Import the file into Mobile Nebula ("from file"), or use it with the
Nebula CLI. Then remove the files from your device: the key left the device.

The steps above are the recommended way. For `renew` and `issue`, give the key again with `-key <file>`: the command
then writes the configuration with the key inline.

## Renew a device

The certificate does not renew by itself. Renew it before its end:

```sh
magrathea admin unmanaged renew -out simon simon
magrathea admin unmanaged renew -key simon/simon.key -out simon simon    # a key from -make-key
```

Then put the new files on the device again. Renew the device also in these cases:

- After a change of the server nodes: the CA bundle and the lighthouses changed.
- When the device loses a group: its certificate with that group goes on the blocklist of all managed hosts (the
  review warns about it).

A renewal blocks the older certificate of the device.

## Stop unmanaged devices

- To stop one device at once, revoke it: `magrathea admin device revoke simon`. This blocks it on all managed hosts.
- `magrathea admin unmanaged gate off` stops new certificates. **It does not stop the existing devices: their
  certificates stay valid until their end.** Revoke each device that must stop.

## Limits

- The device has no overlay DNS, no client settings and no exit node selection. It gets only the fixed unsafe routes
  of its `route:` rules.
- The unmanaged device gets no new blocklist, and it does not check its open connections again. When another device
  loses a group or is restricted, that device can use its old certificate here until the end of the certificate. Its
  open connections can continue after that time.
- The steps in Mobile Nebula are not tested. The VM test `unmanaged` uses the Nebula CLI of nixpkgs (1.10) with the
  files of both ways: the policy, the renewal and a revocation.

# Installation on Windows

A Windows computer can be a device (Windows 10 and 11). It can not be a server node, a subnet gateway or an exit
node: `magrathea server` and `magrathea signer` stop there with an error. For Linux and the general steps (get and
verify the release, the order of an update), refer to [Installation](../installation.md).

Tested in the Windows test VM (Windows 11 on amd64, with a server node and a Linux device in a NixOS test): the
installation, an installation over a running one, the join, the tunnel, the login of the owner, the overlay DNS,
disconnect and connect, and `uninstall -purge`. Not tested: Windows 10, arm64, the tray on a desktop, a download
through a browser (SmartScreen), and Scoop.

## Install on Windows

You need:

- the zip of your architecture (`windows-amd64` or `windows-arm64`) and `SHA256SUMS`, with the signature of
  `SHA256SUMS` checked with minisign ([Get the release](../installation.md#get-the-release));
- a PowerShell with "Run as administrator";
- a join file, an `MGJ1` text or a join link from your admin.

1. Compare the hash of the zip with the line of the zip in `SHA256SUMS`:

   ```powershell
   (Get-FileHash magrathea-<version>-windows-amd64.zip).Hash
   ```

2. Unpack the zip:

   ```powershell
   Expand-Archive magrathea-<version>-windows-amd64.zip .      # arm64: windows-arm64
   cd magrathea-<version>-windows-amd64
   ```

3. Install, in a PowerShell with "Run as administrator":

   ```powershell
   .\magrathea.exe install
   ```

4. Join, in a new shell, also as administrator:

   ```powershell
   magrathea join <join file | MGJ1 text | join link>
   ```

5. Check the result: `magrathea status` shows the device.

The zip has `magrathea.exe`, `wintun.dll` of the authors of wintun with its license (`dist\windows\wintun\`), the
documentation and the licenses. The binary has no Authenticode signature: SmartScreen can warn about a file that a
browser downloaded. The SBOM is `magrathea-<version>-windows.cdx.json`.

## What the installation does

`magrathea install` copies `magrathea.exe` and `wintun.dll` to `%ProgramFiles%\Magrathea` (only the administrators
can change this folder) and adds the folder to the `Path` of the computer. It makes the state folder
`%ProgramData%\Magrathea`: only SYSTEM, the administrators and the agent can open `state`, and the users can not read
the folder. It makes two services that start with Windows:

- `MagratheaAgent` runs `magrathea agent` as the virtual account `NT SERVICE\MagratheaAgent`, without the rights of
  an administrator.
- `Magrathea` runs `magrathea service` as LocalSystem: it starts Nebula (the adapter `Magrathea` of wintun needs the
  rights of SYSTEM) and sets the rule of the overlay DNS.

The service manager starts a service again after a failure. The logs are in `%ProgramData%\Magrathea\log`.

## Security on Windows

- The agent: the named pipe `\\.\pipe\magrathea-agent`. Before the join, only an administrator in a shell with "Run as
  administrator" can use it. After the join, also the Windows user who joined can use it. Other users get "access
  denied".
- A second pipe, `\\.\pipe\magrathea-agent-admin`, is only for administrators with "Run as administrator"; the
  commands try it first. Thus the programs of the user who joined can not take all connections of an administrator.
- **The device keys** are encrypted with keys of DPAPI of the computer ([The host of a
  device](../admin/hosts.md#the-keys-of-a-device)): **a copy of the state folder on another computer can not use them,
  but an administrator of this computer can.**
- **The Windows Firewall does not filter the overlay.** Nebula adds a WFP filter that lets all incoming traffic of its
  adapter pass the Windows Firewall. The policy of the network is the filter of the overlay: an allowed port of
  another device reaches each program on this device that listens on that port, also on all addresses (`0.0.0.0`).
  Magrathea changes no rule of the Windows Firewall.
- The files with secrets that the frontends write with the mode 0600 on other systems (join files, the backup of
  `admin backup`, the key of an unmanaged client, the link file of the web GUI) get a DACL on Windows instead: only
  your user, SYSTEM and the Administrators.

## DNS, exit nodes and the tray

- The overlay DNS: the service sets a rule of the Name Resolution Policy Table (NRPT) for the zone
  (`Get-DnsClientNrptRule` shows it) only while the agent listens on port 53 of the overlay address. It removes the
  rule when Nebula stops.
- The client setting `dns.mode full` covers only the names of the zone; the other names use the DNS of Windows.
- **No exit node and no kill switch on Windows.** The device uses no exit node; `magrathea exit` and
  `magrathea status` tell why ([Routing](../admin/routing.md#exit-nodes)). There are no local hooks.
- The tray: `magrathea tray` in your session; `magrathea tray -install-autostart` starts it at each login
  ([The tray](../tray.md)). Join first in a terminal as administrator: before the join, the tray only
  says that this user can not use Magrathea.

## Scoop

The bucket `scm2342/scoop-magrathea` has the manifest of the newest release (the zip of your architecture with its
checksum from `SHA256SUMS`). Scoop puts `magrathea.exe` into the `Path` of your user. The services need the install
of the binary of Scoop as administrator, also after each `scoop update`.

Give the full path of the binary of Scoop. After the first installation, `magrathea` in a terminal finds the
installed copy in `%ProgramFiles%\Magrathea` first (the `Path` of the computer comes before the `Path` of your user).
That copy installs no new version, and says so.

```powershell
scoop bucket add magrathea https://github.com/scm2342/scoop-magrathea
scoop install magrathea/magrathea
& "$(scoop prefix magrathea)\magrathea.exe" install       # as administrator; again after each scoop update
```

**Scoop checks the zip only against the hash in the manifest.** The bucket is a git repository on GitHub: a person
who can change the bucket can supply another zip with its hash. To check against the release key, compare the hash of
the manifest with the line of the zip in a `SHA256SUMS` that you checked with minisign:

```powershell
scoop cat magrathea/magrathea | Select-String '"hash"'           # the hash of your architecture
Select-String ' magrathea-<version>-windows-amd64.zip$' SHA256SUMS
```

## Update on Windows

Update the server nodes first ([Update Magrathea](../installation.md#update-magrathea)).

- Verify and unpack the new zip, then run `.\magrathea.exe install` in a PowerShell with "Run as administrator". It
  stops both services, replaces the files and starts the services again (also after a failure). The Windows test
  level B tests an installation over the running one.
- Scoop: `scoop update magrathea`, then the install of the binary of Scoop as administrator ([Scoop](#scoop)).

## Remove Magrathea from Windows

Before you remove the state, remove the device from its network: `magrathea forget` on the device, or
`magrathea admin device revoke <name>` by an admin.

| Command | Result |
|---------|--------|
| `magrathea uninstall` in a PowerShell with "Run as administrator" | the services, the program folder (the running binary goes at the next start of Windows), the `Path` entry, the sources of the Event Log and the NRPT rule go; the state and the logs stay |
| `magrathea uninstall -purge` | also `%ProgramData%\Magrathea` (the state, the device keys and the logs) |

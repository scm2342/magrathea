# Spike: windows-vm

- Date: 2026-12-16 to 2026-12-17
- Nebula version: 1.12.0 (the patched copy of Magrathea, `magrathea nebula`)
- Test: `legacyPackages.x86_64-linux.windowsTests.image` (`nix/windows/install.sh`) and
  `windowsTests.runs.spike` (`nix/windows/test.nix`, `run.sh`, `spike.nix`); outside the Nix sandbox `windows-image`
  and `windows-run spike`

## Question

Can a Nix derivation install Windows 11 from the ISO of the owner without a person and without a network, and can a
test run then start Windows from the image, connect through SSH and run Nebula with wintun (plan 52 step b,
ADR-0082)?

## Method

- The ISO (`Windows11_Client_x64_en-us_26300_9457.iso`, 9 GB) is in the store through
  `nix-store --add-fixed sha256`; the derivation gets it with `requireFile`.
- `install.sh` starts QEMU 11.1.2 (first 10.2.4) with KVM: q35 with SMM, OVMF with Secure Boot and the keys of
  Microsoft (`OVMF_VARS.ms.fd` of `OVMFFull`), a TPM 2.0 of swtpm (CRB), 6 GB of memory and 4 CPUs, an AHCI disk,
  the CDs on USB, no network, the CPU model `Skylake-Client-v4` with the Hyper-V enlightenments. A second CD has
  `autounattend.xml`, `setup.ps1`, `seed.ps1` and the Win32-OpenSSH MSI 10.4.0.0 (`fetchurl`). The boot loader of
  the CD asks "Press any key to boot from CD": the script sends Enter through the QEMU monitor in the 6 seconds after
  the firmware starts the CD.
- `autounattend.xml`: Windows 11 Pro with the generic installation key of Microsoft, the local accounts `admin` and
  `user`, no device encryption, no network and no Microsoft account in the OOBE. At the first logon of `admin`,
  `setup.ps1` installs OpenSSH, registers the seed task, turns off the updates, the sample submission of Defender and
  the sleep, reports each step on COM1, and stops the VM.
- `run.sh`: a test run starts the VM from a new copy-on-write layer, with copies of the TPM state and of the UEFI
  variables, an e1000e network of QEMU (SSH on 127.0.0.1:2222) and a seed CD with a new key for each run.
- `spike.nix`: the facts of the system through SSH; a lighthouse on the build host with `tun.disabled` (Nebula then
  answers pings itself); `magrathea nebula` for `windows/amd64` with `wintun.dll` 0.14.1 as a scheduled task of SYSTEM;
  a ping from Windows to the lighthouse through the tunnel.

## Result

- The final `install.sh` completes in the Nix sandbox (two builds of `windowsTests.image`: 686 and 671 seconds; two
  debug builds: 974 and 961 seconds) and outside it (`windows-image`: 996 seconds). The compressed image has 12 GB.
  `setup.ps1` reports: `tpm present=True ready=True`, `secureboot=True`, `edition=Professional`, version
  10.0.26300.9457.
- The causes that the spike found, in the order of the spike:
  - The first version sent Enter for 40 seconds. Setup started earlier, and a late Enter selected "Cancel": Setup
    then waited for an answer to "Are you sure you want to quit?". The screenshots of the QEMU monitor (`screendump`)
    showed it; Windows Setup writes nothing to the serial port. Now: Enter only in the 6 seconds after the line
    `BdsDxe: starting` of the firmware.
  - QEMU 10.2.4 crashed (a segmentation fault) at random. A backtrace with gdb showed the AHCI emulation:
    `ahci_pio_transfer` and `ahci_commit_buf`, when a read completed after Windows reset the port (QEMU issue 437;
    QEMU 11.1 has the fix). The move to nixos-26.11 gives QEMU 11.1.2; the CDs are on USB.
  - With `cache=unsafe` on the disk, the firmware did not find the boot files after the first stage.
  - With an NVMe disk, the boot manager often did not find a complete `\BCD` (0xc0000034) after the first stage
    (3 of 4 runs). The disk is AHCI.
  - With `-cpu host` on the hybrid CPU of the owner (i7-1280P: performance and efficiency cores), Windows stopped with
    WHEA_UNCORRECTABLE_ERROR (0x124). Now: the CPU model `Skylake-Client-v4`, and `taskset` puts the VM on the
    performance cores (`nix/windows/pcores.sh`: `/sys/devices/cpu_core/cpus`, in the Nix sandbox the cores with two
    threads in `/proc/cpuinfo`).
  - With one QEMU process for all boots, the restart at the end of the first stage of Setup hung at random ("Your PC
    will restart in a few moments"; 14 minutes and more without a new boot of the firmware). Other users report the
    same symptom (UTM issue 7648: the warm reset of QEMU and the firmware). Now: `-no-reboot`, and a loop starts a
    new QEMU process (a cold boot) with the same disk, UEFI variables and TPM; swtpm ends with the connection of
    QEMU, so each QEMU gets a new swtpm with the same state.
  - In the Nix sandbox the firmware did not start (no output on the serial port for minutes) until a command came on
    the QEMU monitor (a screenshot, Enter). A monitor command each 5 seconds solves it, and the restarts of Setup
    then also come sooner (about 6.5 minutes against 9 minutes). The cause is not known: it looks like the main loop
    of QEMU waits for an event that does not come. The owner ran `windows-image` outside all sandboxes before the
    other fixes, with the same failure, so the sandbox of the agent (nono) is not the cause.
- A test run has SSH after 37 to 48 seconds. The seed task reports `magrathea-seed: done` on COM1.
- Nebula on Windows: wintun installs its driver and makes the adapter `Magrathea` with 10.99.0.2; Nebula installs
  the WFP filters past Windows Defender Firewall, sets the network category `private`, and makes its control socket
  as a named pipe (`\\.\pipe\ProtectedPrefix\Administrators\nebula-ctl`). The handshake completes, and the ping
  through the tunnel has 3 of 3 replies (below 1 ms), in the Nix sandbox and outside it. The lighthouse uses a free
  UDP port: 4242 can be the Nebula of the host.
- Windows PowerShell 5.1 (the PowerShell of Windows) does not have the parameters of PowerShell 7 (for example
  `Test-Connection -TargetName`). The tests use `ping.exe` and check the text `TTL=`.

## Decision

- The image and the runs are derivations in the Nix sandbox, as ADR-0082 said at the start: `windowsTests.image` and
  `windowsTests.runs.<test>`. The owner first decided on the image outside the sandbox (question 485) and agreed to
  a new attempt; the attempt completed.
- `windows-image` and `windows-run <test>` stay as a fallback outside the sandbox, with the QEMU monitor for the
  diagnosis. `windowsTests.imageDebug` keeps a screenshot of each minute.
- ADR-0082 becomes Accepted.
- Changes to plan 52 §5.1: the disk is AHCI, the CDs are on USB and the network e1000e (no virtio drivers); the TPM
  interface is CRB; the SSH key of a run comes from a seed CD (as for the BSDs), so that the repository has no private
  key; the three workarounds of QEMU.
- Level A (`check-windows`, `nix/windows/level-a.nix`): the test binaries of 70 packages run in the VM as `admin`
  (about 15 minutes with the build). The first run had 99 failures in 17 packages. They had these causes:
  - Windows can not open a folder for a sync ("Access is denied"). Fix: `syncDir` does nothing on Windows (NTFS
    keeps the changes of the entries of a folder in its journal). raft-wal (a module of another project) also syncs
    its folder: the packages of the server node do not run on Windows (Windows is not a server node).
  - A rename over a file that another handle has open fails on Windows (two writers of `agent.json`). Fix: the rename
    of `WriteFileAtomic` tries again for one second.
  - A port that another socket holds gives `WSAEADDRINUSE`, not `EADDRINUSE`: the GUI took a port where another
    process held `[::1]` (S-109 on Windows). Fix: `addrInUse` knows both.
  - The tests that need a later step skip with the step as the reason: the Unix modes (step d, the ACLs;
    `testplatform.UnixModes`), the user of a socket peer (step c), the generation store with symlinks and the control
    socket of Nebula (step e), the keepers of `/etc/resolver` and unbound (step f), the paths of launchd and rc.d, and
    the tests of the server node.
- Next: step c.

## Effect on ADRs and ideas

- ADR-0082: Accepted (2026-12-17), with the image and the runs in the Nix sandbox (question 485).
- No idea changes.

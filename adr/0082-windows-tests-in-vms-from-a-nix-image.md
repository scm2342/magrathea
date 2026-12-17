# ADR-0082: Windows tests in VMs from an image that Nix makes from a local ISO

- Status: Accepted (2026-12-17, after the spike windows-vm; the image and the runs in the Nix sandbox, question 485)
- Date: 2026-12-08

## Context

Windows as a device (plan 52) needs tests on Windows: the service, wintun, the NRPT, the agent socket, the tray. The
owner has no Windows machine and does not want one; the owner has a Windows ISO and a license (question 414). The
code compiles on Linux without cgo (ADR-0004), so only the runs need Windows.

The alternatives:

- WSL2: it is a Linux VM in Windows. The code in it is Linux code; it tests nothing of Windows.
- A Windows machine, or a VM that a person installs and keeps: its state changes with each test and each update, and
  an agent can not make it again.
- The hosted Windows runners of GitHub: free only for a public repository (after the soft release), and no desktop
  session for level C.

The Nix daemon has the feature `kvm` (ADR-0032). A derivation can thus start QEMU and install Windows without a
person (`autounattend.xml`).

## Decision

- The derivation `legacyPackages.x86_64-linux.windowsTests.image` installs Windows 11 from the ISO of the owner
  (`requireFile`) without a network and without a product key (question 413) into a qcow2 image. QEMU runs with KVM
  in the Nix sandbox. Nix keeps the image in the local store as the cache; the build runs again only when an input
  changes.
- Each test run is a derivation too (`windowsTests.runs.<test>`): it starts the VM from a new copy-on-write layer on
  the image of the store. The levels A and B run as Nix builds; level C runs with a window on the desktop of the
  owner (plan 52 §5).
- The image contains Windows: it never goes to another store (`allowSubstitutes = false`), and the Windows
  derivations are not in `checks` (`check-remote` sends the checks to nixbuild.net).
- The levels are not in `check` (memory and CPU); `check-windows` runs level A.
- The devshell commands `windows-image` and `windows-run <test>` run the same scripts outside the Nix sandbox
  (the image in `.cache/windows/image`). They are a fallback, and they help to find the cause of a failed
  installation (the QEMU monitor and screenshots are available).

## Consequences

- An agent in the sandbox can run the levels A and B without a Windows machine and without help of the owner, after
  the owner added the ISO to the store once. The Nix daemon needs the feature `kvm`.
- A new ISO (a new version of Windows) is a change of one hash; all levels then run on the new version.
- The image has no updates of Windows: the tests use the state of the ISO. A test against a Windows with all updates
  needs a new ISO.
- The image uses approximately 10 to 20 GB of the disk of the owner, and one VM approximately 6 GB of memory.
- The image is not reproducible bit by bit. Another host makes another image from the same inputs; `nix build
  --rebuild` reports that the output differs.
- The installation needs three workarounds of QEMU (the spike windows-vm): a new QEMU process for each boot of
  Setup, a monitor command each 5 seconds, and the vCPUs only on the performance cores of a hybrid Intel CPU. A new
  QEMU can make them unnecessary; the spike report has the symptoms.
- No attacker of plan 39 changes: the image is only a test environment.

## Related ideas

None.

# ADR-0083: The security model of Windows: the socket, the services and the keys

- Status: Accepted; the decision on the agent socket is superseded by ADR-0088
- Date: 2026-12-08

## Context

Windows as a device (plan 52) needs the controls of the agent socket, of the processes and of the device keys that
Linux and macOS have. Windows has no uid, no groups of Unix and no capabilities: a local user is a SID, an
administrator without elevation has the group Administrators only as "deny only" (UAC), and wintun needs the rights of
an administrator. Questions 415 to 419 had the alternatives.

## Decision

Questions 415 to 419 (the owner, 2026-12-08):

- **The agent socket**: AF_UNIX, as on Linux and macOS. The agent identifies the peer by the SID in the token of its
  process (`SIO_AF_UNIX_GETPEERPID`, a handle that is open during the check). The ACL of the socket file permits the
  connect only to SYSTEM, Administrators and the user who joined.
- **The users of the socket**: SYSTEM, a member of Administrators with an elevated token, and the user who joined (by
  SID). An administrator without elevation is a normal user.
- **The processes**: the agent runs as a virtual service account (`NT SERVICE\MagratheaAgent`) without the rights of
  an administrator; a second service runs Nebula and the DNS keeper as LocalSystem. This is a conflict of security and
  resilience that the platform decides (ADR-0002): only the code that has `CAP_NET_ADMIN` on Linux runs as
  LocalSystem.
- **The device keys**: DPAPI with the scope of the machine, and an ACL on the key files. The posture reports `dpapi`.
  The TPM comes in a later step.
- **Exit node, kill switch, the DNS mode full**: not in the first Windows release (as macOS, question 405); the device
  and the review say it.

## Consequences

- The clients of the agent socket do not change; the agent gets an identity type for a uid or a SID (plan 52 step c).
- A7a (another OS user): the ACL of the socket file and the check of the SID keep another user out, as the mode and
  the group on Linux. The state folder in `%ProgramData%` needs a protected ACL: its default permits each user to read.
- A7b (malware in the account of the user): a program of an administrator without elevation can not do the
  operations of an administrator; it needs the UAC prompt. The step-up stays the control for a role change.
- Keys at rest: DPAPI protects against a copy of the state folder, not against an administrator on the device or a
  copy of the whole disk (BitLocker protects a disk of a machine that is off). This is weaker than systemd credentials
  with a TPM, and stronger than files on macOS (ADR-0081). The documentation and the frontends say the limit.
- A bug in Nebula or in the DNS keeper runs as LocalSystem. On Linux the same code has only `CAP_NET_ADMIN`.
- Plan 39 §A7 gets the controls of Windows.

## Related ideas

None.

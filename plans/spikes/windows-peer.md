# Spike: windows-peer

- Date: 2026-12-17
- Nebula version: not used
- Test: `nix/windows/winpeer.nix` (`windowsTests.runs.winpeer`; the program `spikes/winpeer`)

## Question

Can the agent, as a virtual service account (`NT SERVICE\MagratheaAgent`, question 417), find the user (the SID) and
the elevation of a peer of its socket on Windows?

## Method

- The service `WinPeer` runs as `NT SERVICE\WinPeer`: a virtual account without the group Administrators, as the
  agent. It serves two AF_UNIX sockets and a named pipe:
  - `admin.sock`: the DACL of the socket file permits only SYSTEM and Administrators;
  - `user.sock`: also the normal account `user` (group Users);
  - `\\.\pipe\winpeer`: the same DACL as `user.sock`.
- For a socket the service gets the PID of the peer (`SIO_AF_UNIX_GETPEERPID`) and tries `OpenProcess` and
  `OpenProcessToken`. For the pipe it also reads one byte and calls `ImpersonateNamedPipeClient` and
  `OpenThreadToken`. It reports the user, the elevation and the state of the group Administrators of each token.
- The clients connect through SSH: as `admin` (an elevated token) and as `user` (sshd gets the key of the run for
  `user`).

## Result

- AF_UNIX: the service gets the PID of each peer, but `OpenProcess` fails with "Access is denied", for the elevated
  admin and for `user`. A virtual service account can not read the token of the process of another user. The way of
  question 415 thus does not give the SID.
- The DACL of the socket file controls the connect: `user` gets "An attempt was made to access a socket in a way
  forbidden by its access permissions" on `admin.sock`, and connects to `user.sock`.
- The named pipe: `ImpersonateNamedPipeClient` gives the token of the client without access to its process:
  - `admin`: `S-1-5-21-…-1000`, elevated, Administrators enabled;
  - `user`: `S-1-5-21-…-1001`, not elevated, no Administrators.
- Windows permits the impersonation only after the server read data from the pipe: the client sends first.
- The strip of the fixup of Nix (binutils) breaks a Go binary for Windows that has symbols: Windows refuses it ("not
  a valid application"). Build with `-s -w` and `dontStrip`.

## Decision

- The agent socket of Windows is a named pipe with impersonation (ADR-0088). Question 415 had this condition: "a
  named pipe only if the spike finds a problem".
- The pipe namespace is global: the agent makes the first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`), and the clients
  check that the owner of the pipe is the service SID of the agent.

## Effect on ADRs and ideas

- ADR-0083: the decision on the agent socket is superseded by ADR-0088; the other decisions stay.
- ADR-0088: new, Accepted (the condition of question 415).
- No idea changes.

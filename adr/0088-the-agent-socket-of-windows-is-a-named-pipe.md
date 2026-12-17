# ADR-0088: The agent socket of Windows is a named pipe with impersonation

- Status: Accepted
- Date: 2026-12-17

## Context

ADR-0083 made the agent socket of Windows an AF_UNIX socket: the agent finds the SID of the peer in the token of its
process (`SIO_AF_UNIX_GETPEERPID`). Question 415 added: "a named pipe only if the spike finds a problem". The spike
windows-peer (`plans/spikes/windows-peer.md`) found it: the agent runs as a virtual service account (question 417), and
such an account can not open the process or the token of another user ("Access is denied"). The agent thus gets only
the PID of a peer, not its SID and not its elevation. A named pipe gives the token of the client through
`ImpersonateNamedPipeClient`, without access to its process.

## Decision

- On Windows the agent serves its API on the named pipe `\\.\pipe\magrathea-agent`, not on an AF_UNIX socket. The
  other platforms keep their Unix socket.
- For each connection the agent reads the first bytes of the request, calls `ImpersonateNamedPipeClient`, and reads
  the SID, the elevation and the groups from the token of the thread; then `RevertToSelf`. A token with the level
  "anonymous" is an unknown caller (refused).
- The users and their rights stay those of ADR-0083 (question 416): SYSTEM, a member of Administrators with an elevated
  token, and the user who joined (by SID).
- The DACL of the pipe permits the connect only to SYSTEM, Administrators and the user who joined. The pipe rejects
  remote clients (`PIPE_REJECT_REMOTE_CLIENTS`).
- The namespace of the pipes is global, and each local user can make a pipe with the name before the agent starts (a
  false agent). The agent makes the first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`) and stops when the name exists.
  The clients check that the owner of the pipe is the service SID of the agent (`NT SERVICE\MagratheaAgent`) before
  they send a request.

## Consequences

- The clients of Windows (the CLI, the TUI, the web GUI, MCP and the tray) dial the pipe instead of a path; the
  protocol (Connect over HTTP) stays. The dial is one function of the code of the client.
- The agent knows the user and the elevation of each call, as with SO_PEERCRED on Linux.
- A7a (another OS user): the DACL of the pipe and the check of the SID keep another user out. A7b (malware in the
  account of the user): a program of an administrator without elevation is a normal user, as in ADR-0083. A false
  agent (a pipe of another user with the name) does not get a request: the clients check the owner.
- The limit of connections for each user (S-80) uses the SID.
- Plan 39 §A7 gets the false agent and its control.

## Related ideas

None.

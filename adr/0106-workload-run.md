# ADR-0106: `magrathea workload run`, an instance of a workload class for each executable

- Status: Accepted (the owner, 2027-01-01, question 673)
- Date: 2027-01-01

## Context

ADR-0102 makes an instance of a workload class from an application that loads the C library `libmagrathea-embed`.
That excludes shell scripts, servers that fork without `exec` (many servers in Ruby, PHP and Python), and small tools
where the binding is larger than the tool. A wrapper outside the project must use the C library too, and it holds the
class token and the keys without the releases and the security reviews of Magrathea (IDEA-0078, a request of
2027-01-01). The owner put IDEA-0078 into release 0.60 (question 655). The Go core of the library
(`internal/embed`) exists; a Go command can use it without cgo (ADR-0004, ADR-0098).

A command that starts a process for each connection is a new way to run an instance. A caller of the overlay then
causes a process start on the host, and the process gets the identity of the caller from its environment. These
points are new for the security of the host, so this ADR records them.

## Decision

1. **A subcommand** `magrathea workload run` runs one instance of a workload class with one overlay port. It starts
   one process of an executable (the handler) for each accepted connection, as inetd does. It uses `internal/embed`
   directly: no cgo, no C library, the same enrollment, keys, renewal and status report as the library. It is in the
   full build and in the minimal build `magrathea-agent` (a local command of the host, ADR-0067; question 668). It
   operates only on Linux in the first release (glibc and musl: the binary is static).
2. **Still only a listener** (ADR-0102 decision 7): the command accepts connections of the overlay. It does not
   forward to a local port or a unix socket (that brings back the hop that ADR-0102 removes), and it opens no
   connection into the overlay.
3. **The handler contract.** The command starts the executable directly, without a shell. Standard input is the
   data of the caller (end of file at the end of the data of the caller); standard output goes to the caller (its
   close ends the output to the caller); standard error is the standard error of the command. The data is the plain
   TCP stream. After the end of the output, the command reads and drops the input for a short time, then closes
   the connection (else a caller that still sends can lose the response).
4. **The identity in the environment.** The command always sets `MAGRATHEA_IDENTITY` (the JSON of
   `magrathea_listener_accept`), `MAGRATHEA_KIND`, `MAGRATHEA_LOGIN` and `MAGRATHEA_DEVICE`, also when they are empty,
   and removes each other `MAGRATHEA_` variable. Thus a value from the environment of the command never looks like an
   identity. The values come from outside: they are never in a command line.
5. **No secret for the handler.** A handler gets no join text, no token and no key: not in its environment, its
   arguments or an open descriptor. The command removes the variables that name the files of the secrets and the
   variables of systemd for the command. It makes its own memory unreadable for processes of its user (not
   dumpable). The handlers get no capabilities and `no_new_privs`.
6. **Limits with safe defaults.** A maximum of handlers at the same time (default 32), a maximum for each caller
   (default 8, question 668), and a time limit for each handler (default 30 seconds). Each handler is in its own process
   group; at the end the command sends SIGTERM, then SIGKILL, to the group. The full guarantee for all children is the
   control group of a systemd unit or of a container; the documentation says this.
7. **A change of the identity stops the handler.** When the instance closes a connection because the identity of
   the caller changed (ADR-0102 decision 7), the command also stops its handler. A closed connection alone does not
   stop a script.
8. **No change of the server nodes.** For the server nodes, an instance of the command is an instance of the
   library with the version of `magrathea`: no new wire field, no state, no feature gate.
9. **The sub-command `magrathea workload leave`** removes the device of an instance and its keys, as
   `magrathea_embed_leave` (question 668). The command is in release 0.60 with plans 77 and 79 (question 662).

## Alternatives

- A separate small binary for containers: a second artifact to build, sign and review, with the same code. The
  minimal build already is small. Rejected.
- A forward to a local port or a unix socket: it brings back the hop and the identity header of ADR-0095. Rejected
  (ADR-0102).
- A wrapper outside the project: it holds the token and the keys without the reviews of Magrathea. Rejected (the
  reason of IDEA-0078).

## Consequences

- Each executable can be an instance, also a shell script, on each Linux host without glibc.
- The key of the instance is in the memory of the command, not of the handler. A handler with the user of the command
  can still read the key directory and the files of the secrets. The option `-handler-user` prevents this;
  without it, the command writes a warning at the start, and the documented unit uses a separate user (question 667).
  This is a conflict between security and ease of use (ADR-0002): the default has the risk of the library, not more.
- A permitted caller can start processes on the host, up to the limits. The cost of a process start for each
  connection limits the throughput; the command is for small services, not for a high rate of connections.
- The threat model (plan 39): A12 also covers a compromised handler of the command; the new entry point is the process
  start for each permitted connection.
- The parity rule of the frontends (plan 55) does not apply: a command of the host, as `hooks` and `k8s proxy`.

## Related ideas

- IDEA-0078 (`magrathea workload run`): this ADR promotes it (plan 78).
- IDEA-0057 (the identity for applications, variant E): the client part (`Dial`) stays in the idea; item 2 of this
  ADR keeps it out of the command.

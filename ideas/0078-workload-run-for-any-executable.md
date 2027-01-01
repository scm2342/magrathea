# IDEA-0078: `magrathea workload run`, an instance of a workload class for any executable

- Status: Promoted to plan 78 (release 0.60) and ADR-0106 (Proposed)
- Date: 2027-01-01
- Related ADRs: ADR-0102 (makes it easier: the Go core `internal/embed` exists; decision 7 stays: only a listener),
  ADR-0004 (no cgo: the command uses `internal/embed` directly), ADR-0104 (the identity of the caller of an instance),
  ADR-0106 (promotes this idea)

## Idea

A command runs an instance of a workload class and starts one process for each connection, as inetd does:

```sh
magrathea workload run -join-file teapot.mgjoin -state-dir /var/lib/teapot/keys -port 80 -- ./teapot.sh
```

- The handler: stdin is the data of the caller (EOF at its end), stdout goes to the caller (the close ends the
  output), stderr goes to the stderr of the command, an exit code that is not 0 goes to the log. The command starts the
  executable directly, without a shell. The data is the plain TCP stream (no HTTP).
- After the handler exits, the command sends the rest of the output, ends the output of the connection, and reads and
  drops the input for a short time before the close (else a handler that does not read a request body can lose its
  response).
- The identity in the environment: `MAGRATHEA_IDENTITY` (the JSON of `magrathea_listener_accept`), `MAGRATHEA_KIND`,
  `MAGRATHEA_LOGIN`, `MAGRATHEA_DEVICE`. The command always sets all four, so that a value from its own environment
  never looks like an identity.
- The flags: `-join-file`, `-state-dir`, `-instance`, `-port`, `-max-handlers` (a low default, for example 32),
  `-timeout` (a default, for example 30 seconds). Over `-max-handlers`, a connection waits in the queue of the
  listener (64).
- The life cycle: a refused configuration gives exit code 1 before a handler starts. At SIGTERM and SIGINT: no new
  connections, a short time for the handlers, then exit code 0; the keys stay.
- Not in the idea: forwarding to a local port or a unix socket (it brings back the hop that ADR-0102 removes), and
  connections into the overlay.

## Reason

Today an instance must load `libmagrathea-embed`. That excludes shell scripts, hosts without glibc (Alpine), servers
that fork without `exec` (many servers in Ruby, PHP and Python), and small tools where the binding is larger than the
tool. A wrapper outside the project must use the C library too and holds the class token and the keys without the
releases and the security reviews of Magrathea. (A request of 2027-01-01, written against release 0.59.0.)

## Notes

- Security:
  - A caller starts a process: `-max-handlers` and `-timeout` need safe defaults; a limit for each caller is possible.
  - A handler never gets the join text, a token or a key: not in the environment, the arguments or an open
    descriptor; remove the variables that name these files.
  - A handler with the user of the command can read the key directory: not worse than the library (the key in the
    memory of the application), but document a separate user for the handler, or add an option.
  - The login and the device name come from outside: only as variables, never in a command line; the documentation
    tells authors to quote them.
  - When the identity of a caller changes, the command also stops the handler (a closed connection does not stop a
    script). When only a rule is removed, the firewall drops the packets and `-timeout` ends the handler.
  - Each handler in its own process group; SIGTERM, then SIGKILL, to the group. For a full guarantee: the control
    group of a systemd unit or a container.
- The acceptance (VM test): a bash teapot handler (418 for each path, `/id` gives the identity); a POST with a large
  body gets its full response; a handler that hangs ends after `-timeout` with its children; over `-max-handlers` no
  more handlers start and the command continues; the environment of a handler has no join text, token or key; SIGTERM
  gives exit code 0 and a new start uses the stored keys.
- Questions of the requester: a subcommand `magrathea workload run` or a separate small binary for containers?
  Which platforms first (the core needs no cgo, so Alpine seems possible; the key directory has code only for Unix)?
  Recommendation to examine: a subcommand of `magrathea` (one binary, one release), Linux with glibc and musl first.

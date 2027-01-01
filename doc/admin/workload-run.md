# magrathea workload run

`magrathea workload run` runs an instance of a [workload class](workloads.md) for an executable, also for a shell
script. The command accepts the connections of one port of the overlay. For each connection, it starts one process of
the executable (the handler), as inetd does. The handler reads the data of the caller from standard input and writes
its answer to standard output. It gets the identity of the caller in its environment.
Use the command for a script or a small program without a C binding. For a server that accepts its own connections,
use [the C library libmagrathea-embed](workload-library.md). The admin makes the class and its tokens
([Workload classes](workloads.md)).

The command has the same enrollment, keys, renewal and status as the library. For the server nodes, an instance of the
command is an instance of the library with the version of `magrathea`.

## The platforms

- Linux on amd64 and arm64, with glibc or musl. The command is in the full build `magrathea` and in the minimal build
  `magrathea-agent`.
- On macOS, the BSDs and Windows, the command stops with the message `magrathea workload run operates only on Linux`.

## Start an instance

You need the join text of the class with a token (`magrathea admin workload token create`), a user for the command,
and an executable.

1. Put the join text into a file that only the user of the command can read. Do not give the join text in a flag: each
   user of the host can read a command line.

   ```sh
   install -m 0600 /dev/null teapot.mgjoin
   cat > teapot.mgjoin   # paste the join text, then Ctrl-D
   ```

2. Start the command with the key directory, the port and the executable after `--`:

   ```sh
   magrathea workload run -join-file teapot.mgjoin -state-dir /var/lib/teapot/keys -port 80 -- ./teapot.sh
   ```

3. Check the log: the line `the instance runs` has the instance name. `magrathea admin workload class show teapot`
   shows the instance.

The first start enrolls the instance. A later start with the same key directory uses the stored keys and certificate:
no server node is necessary while the certificate is valid. Until the instance runs, the log shows the last error of
the start at the level `warn` (`the instance does not run yet`). When the environment has `NOTIFY_SOCKET` (a systemd
unit with `Type=notify`), the command sends `READY=1` when the instance runs.

## The flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-join-file` | necessary | the file of the join text of the class (MGJ1 or a join link) |
| `-token-file` | none | a file with a class token, in place of the token of the join text (only the first enrollment) |
| `-state-dir` | necessary, except with `-k8s-token-file` | the key directory: an absolute path, with the rules of the [library](workload-library.md#the-configuration) |
| `-wrapping-key-file` | none | a file with 32 bytes that encrypt the key directory (for example `$CREDENTIALS_DIRECTORY/<name>`) |
| `-k8s-token-file`, `-class` | none | the ServiceAccount mode ([Enroll with a Kubernetes ServiceAccount](workloads.md#enroll-with-a-kubernetes-serviceaccount)) |
| `-instance` | the name of the token, else a name of the server node | the instance name (a DNS label) |
| `-port` | necessary | the TCP port of the overlay, 1 to 65535 |
| `-max-handlers` | 32 | the handlers at the same time, 1 to 1024 |
| `-max-handlers-per-caller` | 8 | the handlers of one caller at the same time, 1 to the value of `-max-handlers` |
| `-timeout` | `30s` | the longest time of a handler from its start, `1s` to `24h` |
| `-log-format`, `-log-level` | `json`, `info` | the log of the command on standard error |

No flag has a secret value: the secrets are in files.

## The errors of the start

The command checks the configuration before a handler can start. A refusal gives a message on standard error and
the exit code 1. A wrong use of the command (an unknown flag, or no executable after `--`) gives the exit code 2.

| Message | Cause and action |
|---------|------------------|
| `the executable …` | The executable is not found or is not executable. Give a path or a name in `PATH`. |
| `the flag -port is necessary …` | Give `-port` with a value from 1 to 65535. |
| `-max-handlers must be …`, `-max-handlers-per-caller must be …`, `-timeout must be …` | A value is out of its range (refer to [The flags](#the-flags)). |
| `the flag -join-file is necessary`, `-join-file: …` | Give a file with the join text that the user of the command can read. |
| `the flag -state-dir is necessary …` | Give a key directory. Only the ServiceAccount mode can keep the keys in memory. |
| `-wrapping-key-file: the file has … bytes, not 32 bytes` | The file must have exactly 32 bytes. |
| `the command runs as root: a handler as root is refused` | Run the command as a user that is not root. |
| `embed: …` | The library refuses the configuration or the key directory, for example `another process uses the key directory`. |

## The handler

The command starts the executable directly, without a shell, with the arguments after `--`. The sequence shows one
connection from the accept to the close, and where each check is:

```mermaid
sequenceDiagram
    participant C as Caller
    participant I as Instance
    participant R as workload run
    participant H as Handler
    C->>I: TCP connection (the firewall of the class admits it)
    I->>I: limit of the open connections and of each caller
    R->>I: accept when a handler place is free
    R->>H: start in a new process group
    C->>R: data, then the end of the data
    R->>H: standard input, then end of file
    H->>R: standard output, then close or exit
    R->>C: the output, then the end of the output
    R->>R: read and drop the input (at most 2 seconds), then close
    R->>H: SIGTERM, then SIGKILL, to the group that stays
```

- **Standard input** is the data of the caller: the plain TCP stream. The handler reads end of file when the caller
  ends its data.
- **Standard output** goes to the caller. When the handler closes its standard output or exits, the caller gets the
  end of the data at once, also when the handler still runs.
- **Standard error** is the standard error of the command (its log).
- **After the end of the output and the exit of the handler**, the command reads and drops the rest of the input for
  at most 2 seconds, then closes the connection. Thus a caller that still sends (for example the body of a request that
  the handler does not read) gets the full answer, not a reset.
- **The end of the handler:** when its main process exits, the command sends `SIGTERM` to its process group, and
  `SIGKILL` 2 seconds later. A child that stays in the group does not keep the output open.
- **The log:** the exit code 0 is a line at the level `debug`. Another exit code or a signal is a line at the level
  `warn` with the overlay address of the caller, the process ID and the code.

## The limits

| Limit | Default | When it is reached |
|-------|---------|--------------------|
| `-max-handlers` | 32 | The command accepts the next connection only when a handler ended. At most 64 connections wait; over that, a new connection ends at once. The command goes on. |
| `-max-handlers-per-caller` | 8 | A new connection of that caller (its overlay address) ends at once, with a line at the level `warn` (at most one each 10 seconds for each caller). The connections of the other callers do not wait for it. |
| `-timeout` | `30s` | The command sends `SIGTERM` to the process group of the handler, `SIGKILL` 2 seconds later, and closes the connection without the end of the data. A line at the level `warn`: `a handler stopped: it reached the time limit`. |

The time limit counts from the start of the handler. There is no value without a limit.

The command has no limit for the memory or the CPU of the handlers. Use the limits of the systemd unit or of the
container (`MemoryMax=`, `TasksMax=`). Each connection starts a process: use the command for small services, not for
a high rate of connections.

## When the caller or its identity changes

- **The caller ends the connection** (a reset, or the caller stops): the command sends `SIGTERM`, then `SIGKILL`, to
  the process group of the handler.
- **The identity of the caller changes** (a new configuration of the class, for example the caller left a group of
  the rule): the instance closes the connection, and the command stops the handler in the same way, also when the
  handler neither reads nor writes. The log has the line `a handler stopped: the identity of the caller changed` at
  the level `info`.
- **Only a rule is removed** and the identity stays the same: the firewall of Nebula drops the packets of the
  connection. The handler gets no more data, and `-timeout` ends it.

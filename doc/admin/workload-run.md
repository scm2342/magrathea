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

3. Check the log: the line `the instance runs` has the instance name. The device list of each frontend shows the
   instance with its class (refer to [Monitoring](workloads.md#monitoring)).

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
| `-max-handlers-per-caller` | 8, or the value of `-max-handlers` when it is smaller | the handlers of one caller at the same time, 1 to the value of `-max-handlers` |
| `-timeout` | `30s` | the longest time of a handler from its start, `1s` to `24h` |
| `-handler-user` | the user of the command | the user of the handlers ([The user of the handlers](#the-user-of-the-handlers)) |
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
| `the command runs as root: a handler as root is refused …` | Run the command as a user that is not root, or give `-handler-user`. |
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
  `warn` with the overlay address of the caller, the process ID and the code. When the kernel refuses a signal to a
  handler, the line `a handler does not stop: the signal was refused` has the level `warn`: the handler still runs.

## The limits

| Limit | Default | When it is reached |
|-------|---------|--------------------|
| `-max-handlers` | 32 | The command accepts the next connection only when a handler ended. At most 64 connections wait; over that, a new connection ends at once. The command goes on. |
| `-max-handlers-per-caller` | 8 (at most `-max-handlers`) | A new connection of that caller (its overlay address) ends at once, with a line at the level `warn` (at most one each 10 seconds for each caller). The connections of the other callers do not wait for it. |
| `-timeout` | `30s` | The command sends `SIGTERM` to the process group of the handler, `SIGKILL` 2 seconds later, and closes the connection without the end of the data. A line at the level `warn`: `a handler stopped: it reached the time limit`. |

The time limit counts from the start of the handler. There is no value without a limit.

The command has no limit for the memory or the CPU of the handlers. Use the limits of the systemd unit or of the
container (`MemoryMax=`, `TasksMax=`). Each connection starts a process: use the command for small services, not for
a high rate of connections.

## When the caller or its identity changes

- **The connection of the caller fails** (for example a reset): the command sends `SIGTERM`, then `SIGKILL`, to
  the process group of the handler.
- **The identity of the caller changes** (a new configuration of the class, for example the caller left a group of
  the rule): the instance closes the connection, and the command stops the handler in the same way, also when the
  handler neither reads nor writes. The log has the line `a handler stopped: the identity of the caller changed` at
  the level `info`.
- **Only a rule is removed** and the identity stays the same: the firewall of Nebula drops the packets of the
  connection. The handler gets no more data, and `-timeout` ends it.

## The identity of the caller

The command always sets four variables in the environment of the handler, also when they are empty:

| Variable | Value |
|----------|-------|
| `MAGRATHEA_IDENTITY` | the identity as JSON, the same as `magrathea_listener_accept` of the [library](workload-library.md#the-connections) gives |
| `MAGRATHEA_KIND` | `device`, `node` or `unknown` |
| `MAGRATHEA_LOGIN` | the login of the user of the device; empty for a node, a device of a profile and `unknown` |
| `MAGRATHEA_DEVICE` | the device name; empty for a node and `unknown` |

The kind is `unknown` for each caller when the class has no option `identity`. The node name of a node is only in
`MAGRATHEA_IDENTITY`. But Nebula runs in the process of the command, also without the option `identity`: the command
has the certificate of each caller (the device name with the login, and all groups) and its underlay address. A
handler gets only the four variables.

When the four values together are larger than 64 KiB, the command closes the connection without a handler and writes
a line at the level `warn`.

**The values come from outside.** Each caller that the policy admits can cause them. In a script, put each value in
double quotes (`"$MAGRATHEA_LOGIN"`), and read `MAGRATHEA_IDENTITY` only with a JSON parser (for example `jq`). Never
use a value in `eval`, in a command line without quotes, or in a file name without a check. The command never puts a
value into the arguments of the handler.

## Write a handler

The example answers each HTTP request with `418 I'm a teapot`. The path `/id` gives the identity of the caller. The
script does not read the body of a request: the command drops it.

<!-- example: teapot.sh -->
```bash
#!/usr/bin/env bash
# A teapot for magrathea workload run: one HTTP request on standard input, the answer on standard output.
LC_ALL=C # ${#body} counts bytes
read -r method path _ || exit 0
while IFS= read -r line && [ -n "${line%$'\r'}" ]; do :; done # the header lines
if [ "$method $path" = "GET /id" ]; then
  body="$MAGRATHEA_IDENTITY"
else
  body="I'm a teapot. Hello, ${MAGRATHEA_LOGIN:-caller}."
fi
printf 'HTTP/1.1 418 I'\''m a teapot\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n' "$((${#body} + 1))"
printf 'Connection: close\r\n\r\n%s\n' "$body"
```

Start it with `-port 80`, and call it from a device that the policy admits:

```sh
curl http://teapot.teapot.home.internal/id
```

## What the handler can not see

The handler gets no join text, no token and no key: not in its environment, its arguments or an open descriptor.

- **The environment** of the handler is the environment of the command without these variables:
  - each variable that starts with `MAGRATHEA_` (then the command sets the four variables of the identity). Thus a
    value of the command never looks like an identity;
  - `CREDENTIALS_DIRECTORY`, `NOTIFY_SOCKET`, `LISTEN_FDS`, `LISTEN_PID`, `LISTEN_FDNAMES`, `WATCHDOG_USEC` and
    `WATCHDOG_PID` (the variables of systemd for the command);
  - each variable whose value contains the path of `-join-file`, `-token-file`, `-wrapping-key-file`,
    `-k8s-token-file` or `-state-dir`.
- **The descriptors:** the handler gets only 0, 1 and 2. At its start, the command makes each descriptor that it got
  from its parent close-on-exec.
- **The memory of the command:** the command is not dumpable. A process of the same user can not read its memory or
  its environment.
- **The privileges:** the handler has no capabilities, and `no_new_privs` is set. A set-user-ID program in a handler
  gets no privileges.

**A handler with the user of the command can read the key directory, the join file and the wrapping key file.** Use a
separate user for the handlers (refer to [The user of the handlers](#the-user-of-the-handlers)).

A handler that leaves its process group (`setsid`, a daemon) can live after the end of the connection. The full
guarantee is the control group of a systemd unit (`KillMode=control-group`, the default) or of a container.

## Stop, restart and leave

- **Stop:** at `SIGTERM` or `SIGINT` (Ctrl-C), the command closes the port: no new connection, and the connections that
  wait close. The running handlers get 10 seconds. Then the command sends `SIGTERM` to each process group, and
  `SIGKILL` 2 seconds later. It stops the instance and exits with the code 0. A second `SIGTERM` or `SIGINT` ends the
  10 seconds at once. The key directory stays.
- **Restart:** a new start with the same key directory uses the stored keys and certificate. No server node is
  necessary while the certificate is valid.
- **Leave:** to remove the instance (for example when you do not need the service any more), stop the command first.
  Then run `magrathea workload leave`. It starts the instance from the key directory, waits until it runs (at most
  `-wait`, default `30s`), and removes its device and its keys. The key directory and its lock file stay.

  ```sh
  magrathea workload leave -join-file teapot.mgjoin -state-dir /var/lib/teapot/keys
  ```

  The output is:

  ```text
  The instance left its network: its device and its keys are removed.
  ```

  When `magrathea workload run` still uses the key directory, `leave` stops with the message
  `another process uses the key directory … (stop magrathea workload run of this key directory first)`. The leave
  needs a server node that answers.

An instance that stops without `leave` stays a device of the class until the server nodes revoke it (refer to
[The shared name](workloads.md#the-shared-name)).

## The user of the handlers

Without `-handler-user`, the handlers run as the user of the command. They can then read the key directory, the join
file and the wrapping key file, but not the memory of the command. The command writes this line at the level `warn`
at its start: `the handlers run as the user of the command and can read the key directory; use -handler-user`.

**To keep the keys from the handlers, give them a separate user with `-handler-user`.** The handlers then get the user
ID, the group ID and the supplementary groups of that user (from `/etc/passwd` and `/etc/group`). The command needs
the capabilities `CAP_SETUID` and `CAP_SETGID` to start the handlers, and `CAP_KILL` to stop them (the signals of the
time limit, of a change of the identity and of the stop go to the processes of the other user). The handlers get no
capabilities.

The command refuses these configurations at the start (exit code 1):

| Message | Cause and action |
|---------|------------------|
| `-handler-user: a handler as root is refused` | Give a user that is not root. |
| `-handler-user: the user of the command is refused …` | Give another user than the user of the command. |
| `-handler-user: the command can not change the user …` | Give the command `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL`, or run it as root. |
| `-handler-user: user: unknown user …` | Make the user in `/etc/passwd` (a fixed user, not a dynamic user of systemd). |

## Run it as a systemd unit

You need a fixed user for the handlers (here `teapot`), the join file in `/etc/teapot/teapot.mgjoin` (mode 0600,
owner root), and the script in `/usr/local/bin/teapot.sh`. The command runs as a dynamic user of systemd, with its
own key directory that the handlers can not open. Write this unit as `/etc/systemd/system/teapot-run.service`:

```ini
[Unit]
Description=teapot, an instance of the workload class teapot
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
TimeoutStartSec=5min
DynamicUser=yes
StateDirectory=teapot
StateDirectoryMode=0700
LoadCredential=join:/etc/teapot/teapot.mgjoin
ExecStart=/usr/bin/magrathea workload run -join-file %d/join -state-dir /var/lib/teapot/keys -port 80 \
  -handler-user teapot -- /usr/local/bin/teapot.sh
AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL
KillMode=control-group
MemoryMax=256M
TasksMax=64
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

**Do not give the unit the name of the handler user** (here not `teapot.service`). With `DynamicUser=yes`, systemd uses
the name of the unit as the name of the user, and it takes a user with this name that exists. The command then runs as
the handler user, and it refuses `-handler-user`.

- `Type=notify`: the unit is active when the instance runs. The first start enrolls the instance: it needs the quorum
  of the server nodes.
- `KillMode=control-group` (the default) ends each process of the handlers at the stop, also a process that left its
  process group.
- `MemoryMax=` and `TasksMax=` limit all handlers together. The command has no limit of its own for them.
- The dynamic user can use the key directory only through `StateDirectory=`: keep the same name after a change of the
  unit.

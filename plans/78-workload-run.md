# 78. `magrathea workload run`: an instance of a workload class for each executable

Status: implemented (2027-01-02), release 0.60 (questions 655 and 662). The decision is ADR-0106 (Accepted). The
questions Q-a to Q-d are decided (questions 667 and 668, the owner, 2027-01-01; §9).
Related: ADR-0102 (dark services; decision 7: only a listener), ADR-0004 and ADR-0098 (no cgo in `magrathea`),
ADR-0067 (the minimal build), ADR-0104 and plan 77 (the identity of the caller of an instance), plan 73 (dark
services), plan 55 (the parity of the frontends), plan 39 (A12), plan 76 (the rules of the documentation), IDEA-0078
(promoted to this plan).

## 1. The goal and the non-goals

An admin runs an instance of a workload class for each executable, also for a shell script, without the C library:

```sh
magrathea workload run -join-file teapot.mgjoin -state-dir /var/lib/teapot/keys -port 80 -- ./teapot.sh
```

The command accepts the connections of one overlay port and starts one process (the handler) for each connection,
as inetd does. The handler reads the data of the caller from standard input, writes its answer to standard output,
and gets the identity of the caller in its environment.

| In this plan | Not in this plan |
|--------------|------------------|
| one instance, one port, one executable for each command | more than one port in one command (run one command for each instance; an idea if a user asks) |
| Linux (amd64, arm64; glibc and musl: the binary is static) | macOS, the BSDs, Windows (the process control of §4.5 is Linux code; an error "only on Linux" on the other systems) |
| the full build and the minimal build `magrathea-agent` | a container image of its own (the image of the agent can have the command) |
| the class token, the ServiceAccount mode, the key directory and the wrapping key, as in the library | a forward to a local port or a unix socket (ADR-0102: it brings back the hop) |
| the limits of §4.6 and the stop of a handler at a change of the identity | connections into the overlay (ADR-0102 decision 7) |
| the documentation, the VM test, plan 39 | a change of the server nodes, the wire formats, the state or the feature gate (ADR-0106 item 8) |

## 2. The facts of the code (2027-01-01)

- `internal/embed` (the Go core of `libmagrathea-embed`): `Start(Config)` returns at once and enrolls or restores in a
  goroutine; `Instance.Listen(port)` gives a `Listener`; `Listener.Accept()` gives a `net.Conn` and a
  `*serviceid.Identity`; `Instance.Stop()` keeps the keys; `Instance.Leave(ctx)` removes the device and the keys.
  `Config.MaxConns` (default 1024) counts the open connections with the 64 connections that wait for `Accept`
  (`acceptQueue`); over it, a new connection ends at once.
- An accepted connection (`embed.conn`) has `CloseWrite`. `Instance.recheck` closes each connection whose identity
  changed after a new configuration (`callertable.SameIdentity`). The closer of the connection does not learn that
  the close came from the recheck: a handler that does not read or write does not see it.
- The JSON of the identity for the application is `identityJSON` in `cmd/libmagrathea-embed/lib.go` (package `main`,
  cgo): the form of `pkg/serviceid` with the version 1, without the addresses; `kind` is `device`, `node` or
  `unknown`.
- The key directory (`internal/embed/keydir_unix.go`): an absolute path, 0700, the owner is the user of the process,
  a lock against a second process; code only for Unix.
- `Config.Version` goes into the status report (the feature gate uses it for old library versions).
  `embed.Capabilities` is `workload/listen-v1`; no server node reads it. Plan 77 step d adds the host capability
  `device/service-identity-cert` in `internal/embed`: the command gets it with no change of its own.
- The Go standard library opens each file with `O_CLOEXEC`. A descriptor that the command inherits from its parent
  without `FD_CLOEXEC` goes into each child.
- `cmd/magrathea`: the command tree is in `main.go` (`commands`) and `variant_full.go` (`fullCommands`, not in the
  minimal build). `agentUsage` keeps the lines of the commands of the minimal build by name. `frontends.txt` is read
  by `TestFrontendParity`: each leaf command needs a line.
- Patterns that exist: `syscall.AllThreadsSyscall` for `prctl` on each thread (`cmd/magrathea/service_linux.go`,
  `internal/devservice/runner`), `SysProcAttr.Credential` and `Pdeathsig` (`service_linux.go`), the `NOTIFY_SOCKET`
  of systemd (`internal/nebularun`).
- The VM test `embed` (`nix/tests/embed.nix`) has a host of instances without an agent, without root processes of
  Magrathea and without a TUN device, behind a NAT router; it takes the C example from the page
  `doc/admin/workload-library.md` (`<!-- example: example.c -->`).

## 3. Is an ADR necessary?

Yes: ADR-0106 (Proposed). The command stays inside ADR-0102 (an instance of a class, only a listener, the same core),
but it adds a new way to run an instance with new points for the security of the host: a caller of the overlay causes
a process start, the handler gets the identity in its environment, and the rules for the secrets and the limits are
new. An important decision gets an ADR (AGENTS.md).

## 4. The design

### 4.1 The command and its flags

`magrathea workload run [flags] -- <executable> [<argument> …]`, in `cmd/magrathea/workload_run.go` (the flags, the
checks, the start of the instance) and `internal/workloadrun` (the handlers; Linux code in `*_linux.go`, an error on the
other systems). A top-level command `workload` with the sub-command `run` (and `leave`, question 668) in `main.go`, thus
in both builds; `agentUsage` keeps `workload`.

| Flag | Default | Meaning |
|------|---------|---------|
| `-join-file` | necessary | the file of the join text of the class (MGJ1 or a join link); never the text in a flag: a command line is visible to each user of the host |
| `-token-file` | none | a file with a class token, in place of the token of the join text (the first enrollment only) |
| `-state-dir` | necessary, except in the ServiceAccount mode | the key directory (an absolute path; the rules of the library) |
| `-wrapping-key-file` | none | a file with 32 bytes that encrypts the state file (for example in `$CREDENTIALS_DIRECTORY`) |
| `-k8s-token-file`, `-class` | none | the ServiceAccount mode, as in the library |
| `-instance` | the name of the token, else a name of the server node | the instance name (a DNS label) |
| `-port` | necessary | the TCP port of the overlay, 1 to 65535 |
| `-max-handlers` | 32 | the handlers at the same time, 1 to 1024 |
| `-max-handlers-per-caller` | 8, or `-max-handlers` when it is smaller | the handlers of one caller at the same time, 1 to `-max-handlers` (question 668) |
| `-timeout` | 30s | the longest time of a handler from its start, 1s to 24h |
| `-handler-user` | the user of the command | the user (and its groups) of the handlers (question 667) |
| `-log-format`, `-log-level` | as `hooks` | the log of the command (`addLogFlags`) |

Technical defaults (decided here): one port; no flag with a secret value; `-timeout` has no "no limit" value; the
values of the idea (32, 30 seconds) stay. The command sets `Config.MaxConns` to `-max-handlers` plus 64 (the queue of
the listener), so that the numbers in the log and in the documentation agree. `Config.Version` is the version of
`magrathea`: the server nodes see the instance as an instance of the library of that version (ADR-0106 item 8).

### 4.2 The start and the exit codes

1. The command makes each inherited descriptor from 3 up close-on-exec (`close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`;
   on a kernel before 5.11, the list of `/proc/self/fd` with `F_SETFD`). It sets itself not dumpable
   (`PR_SET_DUMPABLE` 0): a process of the same user can not read its memory or `/proc/<pid>/environ`. It clears its
   ambient capabilities on each thread (`PR_CAP_AMBIENT_CLEAR_ALL`) and sets `no_new_privs` (§4.4).
2. It checks the configuration before a handler can start. A refusal gives a message and exit code 1:
   - the executable is not found (`exec.LookPath`) or is not executable; a relative path becomes absolute now;
   - a flag is out of its range; `-port` is missing; `-join-file` can not be read;
   - the command runs as root (uid 0) and `-handler-user` is not set: a handler as root is refused;
   - `-handler-user` is set and the command can not change the user (no `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL`);
   - `embed.Start` refuses the configuration or the key directory (the rules of the library, also "another process
     uses the key directory");
   - the system is not Linux.
   A usage error (an unknown flag, no executable after `--`) gives exit code 2, as the other commands.
3. It starts the instance (`embed.Start`) and the listener (`Instance.Listen`). The enrollment and the first start go on
   in the background, as in the library; the command logs the last error of the status. When Nebula runs, it logs
   the instance name and, when `NOTIFY_SOCKET` is set, sends `READY=1` (a unit with `Type=notify`).
4. A listener error after the start (for example the port is in use in the stack) gives exit code 1 after the stop of
   §4.7.

### 4.3 One connection

The sequence shows one connection from the accept to the close, and where each check is:

```mermaid
sequenceDiagram
    participant C as Caller (device)
    participant I as Instance (internal/embed)
    participant R as Command (workload run)
    participant H as Handler (process group)
    C->>I: TCP connection (the firewall of the class admits it)
    I->>I: limit of the open connections and of each caller
    R->>I: Accept: the connection and the identity
    R->>R: limit -max-handlers (else the connection waits in the queue)
    R->>H: start: stdin and stdout pipes, the environment of §4.4, a new process group
    C->>R: data, then the end of the data
    R->>H: stdin, then end of file
    H->>R: stdout, then close or exit
    R->>C: the rest of the output, then the end of the output (CloseWrite)
    R->>R: read and drop the input (at most 2 seconds), then close
    R->>H: SIGTERM, then SIGKILL, to the group that stays
```

- **The pipes.** Standard input and standard output are two pipes (`os.Pipe`), not a socket pair: when the handler
  closes its standard output, the caller gets the end of the data at once, also when the handler still reads. Standard
  error is the standard error of the command (no copy, no prefix).
- **The input.** A goroutine copies the connection to the pipe of standard input. At the end of the data of the
  caller, it closes the pipe (end of file for the handler). When the handler closed its standard input (the write
  gives `EPIPE`), the goroutine reads and drops the rest until the end of the connection.
- **The output and the half-close.** A goroutine copies the pipe of standard output to the connection. At the end of
  file (the handler closed its standard output or exited), it calls `CloseWrite` on the connection.
- **The drain.** After the end of the output and the exit of the handler, the command reads and drops the input until
  the end of the data of the caller, at most 2 seconds (technical default), then closes the connection. Reason: a
  close with data in the receive buffer sends a reset, and the caller can lose the response (a handler that does not
  read the body of a request).
- **The end of the handler.** When the main process of the handler exits, the command sends SIGTERM to its process
  group, and SIGKILL 2 seconds later (technical default), so that a child does not keep the output open. The
  exit code 0 is a line at the level `debug`; another exit code or a signal is a line at the level `warn` with the
  overlay address of the caller, the process ID and the code (no login: the log of the host is not the audit).
- **The time limit.** `-timeout` counts from the start of the handler. At its end: SIGTERM to the group, SIGKILL
  2 seconds later, and the connection closes (no half-close). A line at the level `warn`.
- **The caller ends.** An error of the connection (a reset, the stop of the instance) closes the pipes, and the
  command sends SIGTERM, then SIGKILL, to the group.

### 4.4 The environment and the descriptors of the handler

- **The identity.** The command always sets four variables:

  | Variable | Value |
  |----------|-------|
  | `MAGRATHEA_IDENTITY` | the JSON of `magrathea_listener_accept` (`embed.IdentityJSON`, §5 step a): the same bytes as the library |
  | `MAGRATHEA_KIND` | `device`, `node` or `unknown` |
  | `MAGRATHEA_LOGIN` | the login of the user of the device; empty for a node, a device of a profile and `unknown` |
  | `MAGRATHEA_DEVICE` | the device name; empty for a node and `unknown` (the node name is only in `MAGRATHEA_IDENTITY`) |

  A class without the option `identity` gives `unknown` for each caller (as the library). The environment of a
  handler is at most 64 KiB for these four values (technical default; the kernel limit of one variable is 128 KiB);
  over it, the command closes the connection with a line at the level `warn` and starts no handler.
- **The removal.** The environment of the handler is the environment of the command without: each variable that
  starts with `MAGRATHEA_` (before the four are set); `CREDENTIALS_DIRECTORY`; `NOTIFY_SOCKET`; `LISTEN_FDS`,
  `LISTEN_PID`, `LISTEN_FDNAMES`; `WATCHDOG_USEC`, `WATCHDOG_PID`; each variable whose value contains the path of
  `-join-file`, `-token-file`, `-wrapping-key-file` or `-k8s-token-file`. The arguments of the handler are only the
  arguments after `--`.
- **The descriptors.** The handler gets exactly 0, 1 and 2 (§4.2 step 1 makes each inherited descriptor
  close-on-exec; `exec.Cmd` without `ExtraFiles`). The lock of the key directory, the state file and the sockets of
  Nebula are close-on-exec.
- **The privileges.** The handler has no capabilities: the command cleared its inheritable and its ambient set (§4.2),
  and the permitted and the effective set of a process that is not root are empty after `execve`. The change of the
  user alone does not do that: from one user that is not root to another, the kernel keeps the ambient set. Only a
  change from the user ID 0 clears it. `no_new_privs` is inherited: a set-user-ID
  program in a handler gets no privileges. The handler is dumpable again after `execve` (its own memory, not the
  memory of the command).
- **Login and device names in scripts.** The values come from outside. They are never in a command line of the
  command. The documentation tells authors to quote them (`"$MAGRATHEA_LOGIN"`) and to use `MAGRATHEA_IDENTITY` only
  through a JSON parser. A unit test starts a handler with a login that has shell characters and checks that the value
  arrives unchanged and that no shell runs.

### 4.5 Process groups and the end of the children

- Each handler starts with `Setpgid` (its own process group) and `Pdeathsig` SIGKILL (the handler ends when the
  command ends without its stop).
- The signals of §4.3 go to the group (`kill(-pgid, …)`). A child that leaves the group (`setsid`) or a second
  daemon fork escapes this. The full guarantee is the control group of a systemd unit (`KillMode=control-group`, the
  default) or of a container: the documentation says this, and the unit example has it.
- `Pdeathsig` belongs to the thread of the parent that started the child. The Go runtime ends a thread only in rare
  cases (a locked goroutine that exits); the control group of the unit stays the guarantee (§9).

### 4.6 The limits

- **`-max-handlers`** (default 32): the command calls `Accept` only when a place is free. The other connections wait
  in the queue of the listener (64). Over the queue, a new connection ends at once (the message of the library). The
  command goes on.
- **`-max-handlers-per-caller`** (default 8, question 668): `internal/embed` gets `Config.MaxConnsPerCaller` (0: no
  limit, as today). The listener checks it before the queue, by the overlay address of the caller: thus one caller can
  not fill the queue for all others. Over the limit, the connection ends at once with a line at the level `warn` (at
  most one line each 10 seconds for each caller, technical default). The library keeps 0 (no change of its ABI in 0.60).
- **`-timeout`** (default 30 seconds): §4.3.
- A limit of the memory or of the CPU of the handlers is not in the command: the limits of the systemd unit or of the
  container (the documentation shows `MemoryMax=` and `TasksMax=`).

### 4.7 The stop and the life cycle

- At SIGTERM or SIGINT: the command closes the listener (no new connections; the waiting connections close), gives the
  running handlers 10 seconds (technical default; less than `TimeoutStopSec` of systemd), then sends SIGTERM to each
  group and SIGKILL 2 seconds later, stops the instance (`Instance.Stop`: the keys stay), and exits with code 0.
  A second SIGTERM or SIGINT skips the 10 seconds.
- A new start with the same key directory uses the stored keys and certificate (the library rule: no server node is
  necessary while the certificate is valid).
- `magrathea workload leave` (question 668): starts the instance from the key directory, waits until it runs (at most
  `-wait`, default 30 seconds), calls `Instance.Leave` (the device and the keys are removed), and exits. It refuses a
  key directory that another process uses (the lock): stop the `run` command first.

### 4.8 The caller identity changes

- `internal/embed` gives each accepted connection a `Done() <-chan struct{}`, closed at each close of the connection
  (also by `recheck`), and `Err()`, the reason of the close (`embed.ErrIdentityChanged` after a recheck). The command
  watches `Done()` for the whole life of the handler, also after the end of the input.
- When the connection closes before the end of the handler: SIGTERM to the group, SIGKILL 2 seconds later, a line at
  the level `info` ("a handler stopped: the identity of the caller changed").
- When only a rule is removed and the identity is the same: the firewall of Nebula drops the packets, the TCP
  keepalive of the library ends the connection, and `-timeout` ends the handler.
- Plan 77: the recheck operates in both modes (`table` and `certificate`), so this needs no change for ADR-0104.

### 4.9 The user of the handlers (question 667)

- Without `-handler-user`, the handler runs as the user of the command. It can then read the key directory, the join
  file and the wrapping key file (the same user), but not the memory of the command (not dumpable). This is not worse
  than the library (the key is in the memory of the application). The command writes a line at the level `warn` at
  the start: "the handlers run as the user of the command and can read the key directory; use -handler-user".
- With `-handler-user <user>`: the command needs `CAP_SETUID` and `CAP_SETGID` for the start, and `CAP_KILL` for the
  end of a handler (for example `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL` in the unit, or root in a
  container). Without `CAP_KILL` the kernel refuses the signals to the processes of the other user: the time limit, a
  change of the identity and the stop do not end a handler (the VM test found it; a refused signal is a line at the
  level `warn`). The handler gets the user ID, the
  group ID and the supplementary groups of that user (`SysProcAttr.Credential`), no capabilities (the ambient set is
  clear; a change of the user ID from 0 clears all), and `no_new_privs`. The command refuses a `-handler-user` that is
  root or that is the user of the command.
- The documentation shows the unit with `DynamicUser=` for the command and a fixed user for the handlers.

### 4.10 The parity of the frontends (plan 55)

The rule does not apply: `workload run` and `workload leave` are commands of the host, as `hooks`, `wgbridge run` and
`k8s proxy`. They do not change the network (the class, the tokens and the instances have their functions in all
frontends since release 0.58). `frontends.txt` gets the lines with "no: a command of the host (an instance of a
workload class)", and `doc/frontends.md` lists them in "Only in the CLI".

### 4.11 The interplay with plan 77

- Plan 77 step d changes `internal/embed/run.go` (the capability) and the VM test `embed`; this plan changes
  `internal/embed/listen.go` (§4.6, §4.8) and adds a part to the same VM test. The changes do not overlap; the step that
  comes second adapts to the first.
- Plan 77 is in revision (questions 660 to 662). The revision keeps the capability `device/service-identity-cert`
  that `internal/embed` reports in its step d; the command gets it through `internal/embed`, with no change of its own.
- The command needs no change for the mode `certificate`: the identity comes from `Accept`, and its JSON does not
  change (plan 77 §7).
- The VM test of this plan checks the identity of a caller through the command after plan 77 step d (the mode
  `certificate`, when it is there), and the close at a reduction (a removed group) through §4.8.

## 5. The steps

Each step ends with a working and tested state, with its documentation in the same commit. Each behavior starts with
a test that fails. Before each commit: `go test` of each changed package and of `internal/mcp`, gofmt, the lint (also
with `--build-tags magrathea_agent` for `cmd/magrathea`). The tests do not use the agent of the host. The tests of
the handlers use the test binary as the handler (the helper-process pattern: `TestMain` runs a handler function when
an environment variable of the test is set), so that they need no shell of the build host. The sizes are estimates
of the new and changed lines with the tests.

- [x] **(a) The core: the signal of the close, the limit for each caller, one JSON.** `internal/embed`: `Done()`
  and the reason of the close on an accepted connection (§4.8); `Config.MaxConnsPerCaller` in `Listener.loop`, before
  the queue (§4.6); `IdentityJSON` moves from `cmd/libmagrathea-embed/lib.go` to `internal/embed`, and the library
  calls it. Tests first: a recheck after a new caller table closes `Done()` with `ErrIdentityChanged`; a close of the
  application closes `Done()` with another reason; with the limit 2, the third connection of one caller ends at once
  and a connection of another caller is accepted; 0 keeps the behavior of today (the existing `acceptlimit_test.go`);
  the JSON has the same bytes as before the move (a golden test in `lib_test.go` and in `internal/embed`). Docs: none
  (no behavior for a user). Size: approximately 250 lines. Done: `embed.Conn` (the interface of an accepted
  connection: `CloseWrite`, `Done`, `Err`), `ErrIdentityChanged` (also for the close of S-637 in the accept loop),
  `Config.MaxConnsPerCaller` with one log line each 10 seconds for each caller, `embed.IdentityJSON`; the tests
  `TestDoneAfterRecheck`, `TestMaxConnsPerCaller`, `TestIdentityJSONGolden` and `TestIdentityJSON` of the library.
- [x] **(b) The command and its checks.** `cmd/magrathea/workload_run.go`, `internal/workloadrun` with an interface for
  the instance (a fake instance in the tests: a listener of `net.Pipe` connections with an identity); the flags of §4.1;
  the start of §4.2 (the descriptors, not dumpable, the ambient set, `no_new_privs`, the checks, the exit codes);
  `NOTIFY_SOCKET`; `frontends.txt`, `agentUsage` (the command is in both builds, question 668), the help text; the size
  of `magrathea-agent` before and after the step, written into this plan. In this step a connection gets no handler yet:
  it closes at once. Tests first: each refusal of §4.2 step 2 gives exit code 1 and its message, and no handler starts
  (a handler that writes a marker file); a usage error gives 2; an inherited descriptor without `FD_CLOEXEC` is
  close-on-exec after the start; the process is not dumpable; `TestFrontendParity`; the help of both builds. Docs: the
  new page `doc/admin/workload-run.md` (what it is, the start, the flags, the errors of the start), a line in
  `doc/README.md`, `doc/frontends.md`. Size: approximately 450 lines.
  Done: `cmd/magrathea/workload_run.go`, `internal/workloadrun` (`Harden`: `close_range` with the fallback of
  `/proc/self/fd`, not dumpable, the inheritable and the ambient capabilities cleared on each thread, `no_new_privs`);
  the tests `TestWorkloadRunRefusals`, `TestWorkloadRunStart` (READY=1 through a `NOTIFY_SOCKET`) and `TestHarden`
  (in a child process; the fallback only where `/proc/self/fd` can be read). Addition: `Harden` also clears the
  inheritable set, because a unit with `AmbientCapabilities=` sets it and it stays over `execve` (§4.4: `CapInh` 0).
  The size of `magrathea-agent` (linux/amd64, `-s -w`): 28,602,528 bytes before, 28,790,944 bytes after
  (+188,416 bytes, +0.7 %; `internal/embed` and its packages were already in the build through `internal/overlayproxy`,
  except the core itself).
- [x] **(c) The handlers: the process model.** `internal/workloadrun`: the pipes, the copy in both directions, the
  half-close, the drain, the process group, the end of the handler, `-timeout`, `-max-handlers`, the log lines of
  §4.3; `-max-handlers-per-caller` into `Config.MaxConnsPerCaller`; the stop at a change of the identity (§4.8).
  Tests first: a handler that reads only the first line of a request of 1 MiB and answers: the caller gets the full
  response (the drain); a handler that closes its standard output and goes on: the caller gets the end of the data at
  once; a handler that starts a child and hangs: after `-timeout` neither the handler nor the child runs; with
  `-max-handlers 2`, a third connection gets no handler until one ends, and the command goes on; an exit code 3 gives
  one line at the level `warn`; a close of the fake connection with `ErrIdentityChanged` stops a handler that neither
  reads nor writes; a reset of the caller stops the handler. Docs: `doc/admin/workload-run.md` (the handler contract,
  the limits, the sequence diagram of one connection). Size: approximately 650 lines.
  Done: `internal/workloadrun` (`Server.Serve`, `Server.Shutdown`, `handle`); the tests `TestHandlerDrain`,
  `TestHandlerCloseOutput`, `TestHandlerTimeout`, `TestHandlerMax`, `TestHandlerExitCode`,
  `TestHandlerIdentityChanged`, `TestHandlerCallerReset` (the handler is the test binary through `TestMain`; a
  heartbeat file in place of `/proc`). Additions: `embed.conn` sets the reason of the close before it closes the
  socket (else a reader of the socket can see the close before `Err`); the drain also sets a write deadline on the
  pipe of the input (a child outside the group can hold the input).
- [x] **(d) The handlers: the environment and the secrets.** §4.4: the four variables, the removal, the size limit,
  the descriptors, the privileges. Tests first: the environment of the command has `MAGRATHEA_LOGIN=evil`,
  `CREDENTIALS_DIRECTORY`, `NOTIFY_SOCKET` and a variable with the path of the join file: the handler sees exactly the
  four values of the identity and none of the others; a caller of the kind `unknown` gives the four variables with
  empty values; the handler has only the descriptors 0, 1 and 2 (it lists `/proc/self/fd`), also when the command
  inherited a descriptor without `FD_CLOEXEC`; `CapEff`, `CapPrm`, `CapInh` and `CapAmb` of the handler are 0 and
  `NoNewPrivs` is 1 (`/proc/self/status`); a login with shell characters arrives unchanged; an identity over the size
  limit closes the connection without a handler. Docs: `doc/admin/workload-run.md` (the environment, what the handler
  can not see, the quotes in scripts, a security section). Size: approximately 450 lines.
  Done: `internal/workloadrun/env.go`; the tests `TestHandlerEnvironment`, `TestHandlerEnvironmentLimit`,
  `TestHandlerDescriptorsAndPrivileges` (the command is a child process with an inherited descriptor; the handler
  lists its descriptors with `fstat`, not `/proc`, and ignores the descriptors of its own Go runtime: epoll and
  eventfd have no file type; it also checks that standard input and output are blocking). Additions: the removal also
  takes the variables with the path of `-state-dir` (the acceptance point 5 of §6 checks the path of the key
  directory), and each path also in its absolute form. The page has the example `teapot.sh` for the VM test.
- [x] **(e) The stop, and `workload leave`.** §4.7. Tests first (with the fake instance and a signal channel in place
  of the real signals): SIGTERM closes the listener, a running handler gets 10 seconds (a fake clock), then SIGTERM and
  SIGKILL to its group, `Stop` is called, exit code 0; a second SIGTERM skips the wait; `leave` calls `Leave` and
  refuses a key directory that another process uses (the error of the lock). Docs: `doc/admin/workload-run.md` (stop,
  restart, leave), `doc/admin/workloads.md` (the two ways to run an instance: the library or the command; the
  intro and "Suspend, resume and remove"), `doc/admin/workload-library.md` (one sentence: for a script or a program
  without a C binding, use the command). Size: approximately 300 lines.
  Done: `Server.Shutdown` with the grace time and the skip of a second signal; `magrathea workload leave`
  (`-join-file`, `-state-dir`, `-wrapping-key-file`, `-wait`); the tests `TestShutdownGrace`, `TestShutdownSkip`,
  `TestWorkloadRunStop`, `TestWorkloadLeave` (short and long grace times in place of a fake clock). `leave` needs
  `-join-file` too: `embed.Start` refuses a configuration without a join text.
- [x] **(f) The user of the handlers (question 667).** §4.9: `-handler-user`, the check of the capabilities at the
  start, the refusals, the warning without the flag. Tests first: the attributes of the start (`SysProcAttr.Credential`
  with the user, the group and the supplementary groups of a fake user database); the refusals (root, the own user, no
  capabilities: a fake of the capability check); the warning line. The change of the user itself needs root: the VM test
  covers it. Docs: `doc/admin/workload-run.md` (a systemd unit with a separate user of the handlers, `MemoryMax=`,
  `TasksMax=`, `KillMode=control-group`). Size: approximately 250 lines.
  Done: `-handler-user` (a name or a user ID; `os/user` reads `/etc/passwd` and `/etc/group`: a fixed user, not a
  dynamic user of systemd), `workloadrun.LookupUser`, `workloadrun.CanSetID` (`CAP_SETUID`, `CAP_SETGID` and, after
  the VM test, `CAP_KILL` in the effective set); the tests `TestWorkloadHandlerUser`, `TestSysProcAttr`,
  `TestLookupUser`. The unit of the page uses `DynamicUser=yes`, `LoadCredential=` for the join file (`%d/join`),
  `StateDirectory=` and `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL`. The size of `magrathea-agent` after the
  steps a to f: 28,840,096 bytes (+237,568 bytes, +0.8 % against the state before step b).
- [x] **(g) The VM test, plan 39 and the status.** §6; plan 39 (§7); `README.md` (the status: an instance for each
  executable); `CHANGELOG.md`; `internal/userdocs` (the new page in the list of `workloadpeer_test.go`: the operator
  sees the certificate of each caller); the review of all changed pages of `doc/` against the code (plan 76). Size:
  approximately 400 lines.
  Done: the part "workload run" of `nix/tests/embed.nix` (the class `teapot`; the unit `tea` of the
  user `app` with `Type=notify`, the join file and the wrapping key as credentials, `-timeout 5s -max-handlers 2`; the
  unit `teau` as the unit of the page, with `DynamicUser=yes` and `-handler-user teapot`, `-timeout 120s`, for the
  change of the identity: the test empties the group `tea` of the rule). Plan 39 (§2, A3, A12, §4), `README.md`,
  `CHANGELOG.md` and `workloadpeer_test.go` are done. The VM test passes (2027-01-01). Its first runs found two
  faults of the command (a `-max-handlers` under 8 without `-max-handlers-per-caller` was refused; `-handler-user`
  without `CAP_KILL` could not stop a handler) and four faults of the test; all are fixed.

Total: approximately 2,750 lines. The order is a, b, c, d, e, f, g. All steps are in release 0.60 (question 662).

## 6. The VM test

The VM test `embed` gets a part "workload run" on the host of the instances (no agent, no root process of Magrathea,
no TUN device, behind the NAT router). The host gets the minimal build `magrathea-agent` (the test also proves the
command in that build). The handler is the bash teapot of the page `doc/admin/workload-run.md`, as it is in the page
(`<!-- example: teapot.sh -->`, as the C example): it answers `418 I'm a teapot` for each path; `/id` gives
`MAGRATHEA_IDENTITY`; the test adds the paths `/hang` (a child `sleep 1000`, then `sleep 1000`) and `/env` (the
environment and `/proc/self/fd`) in a second handler of the test, not in the page.

The command runs as a transient unit of the user `app` with `-timeout 5s -max-handlers 2`, a class token and a key
directory; a second unit runs it with `-handler-user teapot` (with the ambient capabilities `CAP_SETUID`, `CAP_SETGID`
and `CAP_KILL`, §4.9): its handler can not read the key directory, its inheritable, permitted, effective and ambient
sets are empty, and `no_new_privs` is set.

The six points of the acceptance (IDEA-0078), each a subtest with its diagnostic data in the log:

1. **The teapot and the identity.** `curl` from the device of alice: `GET /` gives 418; `GET /id` gives the JSON with
   the kind `device`, the login `alice` and the device name.
2. **A large body.** `POST /` with a body of 8 MiB (the teapot does not read it): the caller gets the full response
   and no reset (`curl` exit code 0).
3. **A handler that hangs.** `GET /hang`: after 5 seconds the connection closes; `pgrep -u app sleep` (or
   `-u teapot`) finds no process; the log of the command has the line of the time limit.
4. **The limit of one caller.** Two connections to `/hang` and a third to `/`: with `-max-handlers 2` the limit of one
   caller is 2 too, so the third connection ends at once, and the log has the line of the limit; the command still
   runs; after the two handlers end, a connection gets 418 at once. The wait at `-max-handlers` needs a second
   caller: the Go test `TestHandlerMax` has it (the VM test has only the caller alice; the first run found this).
5. **No secret in the handler.** `GET /env`: the output has none of the join text, the class token, the wrapping key,
   the key directory path, `CREDENTIALS_DIRECTORY`, `NOTIFY_SOCKET`; the descriptors are only 0, 1 and 2; the unit
   sets `MAGRATHEA_LOGIN=evil`, and the handler sees the login of the caller. With `-handler-user`: the
   handler can not read the key directory (`ls` fails).
6. **Stop and restart.** `systemctl stop` of the unit: the exit code of the main process is 0
   (`ExecMainStatus`); a new start with the same key directory gives the same device ID (`admin workload class show`
   has one instance) and answers 418.

In addition: **the identity changes.** The owner removes alice from the group of the rule while `/hang` of alice
runs: the handler ends before the time limit with the line of §4.8 (with plan 77: through the row of the reduction).

Not tested by a VM test: the limit for each caller over the overlay (the unit test of step a covers it), the kernels
before 5.11 (the fallback of §4.2; a unit test with the fallback forced).

## 7. The threat model (plan 39)

Step g changes plan 39:

- §2, the table of the parts: the line "Instance of a workload class" gets "or `magrathea workload run` with a handler
  for each connection (release 0.60, plan 78, ADR-0106)"; the asset "the keys in the memory of the command, not of the
  handler".
- A12 becomes "a compromised application with the dark-service library, or a compromised handler of
  `magrathea workload run`":
  - **Entry points:** in addition, the start of a handler for each permitted connection.
  - **Can:** a handler with the user of the command reads the key directory, the join file and the wrapping key file;
    a handler with its own user can not, but it sees the data and the identity of its connection.
  - **Controls:** the limits of §4.6; a handler gets no secret in its environment, arguments or descriptors; the
    command is not dumpable; the handlers have no capabilities and `no_new_privs`; the stop at a change of the identity.
  - **Stays:** a child that leaves the process group lives until the control group of the unit ends it; a permitted
    caller can use the CPU and the memory of the host up to the limits of the unit.
- A3 (a malicious device of the network) gets one line: a permitted caller of a class with the command can start
  handlers up to `-max-handlers-per-caller`, and each process start costs the host more than a connection to the
  library.
- §4 (functions with their own risks): one line for the command with the attackers A12 and A3 and the controls above.

## 8. Risks

| Risk | Control |
|------|---------|
| A handler gets a secret through a path that the denylist does not know (a variable of another init system) | the descriptors and the arguments are closed by construction; the documentation recommends `-handler-user`; the VM test checks the real unit |
| A child of a handler survives the command | the process group; `Pdeathsig`; the control group of the unit (documented as the guarantee) |
| Many short connections make many process starts | `-max-handlers`, the limit for each caller; the documentation: for small services, not for a high rate |
| The drain is too short for a slow caller, and the caller gets a reset | 2 seconds after the end of the output; the caller has the full response in its buffer before the reset in the normal case; the test with 8 MiB |
| A script uses a login without quotes | the documentation and the example quote each value; the values are never in a command line |
| `ambient` capabilities go into a handler through a path that the command does not clear | the clear in the command is the only control when the command is not root (a change of the user keeps the ambient set, §4.4); the VM test `embed` reads the capabilities of a handler in a unit with `AmbientCapabilities=` |
| A conflict with plan 77 in `internal/embed` and in the VM test `embed` | §4.11: different files; the second step adapts |

## 9. Decisions

- **Question 667 (Q-a), the user of the handlers.** `-handler-user` is an option. Without it, the command writes a
  warning at the start; the documented systemd unit uses a separate user of the handlers (§4.9, step f). Reason: the
  risk of the default is the risk of the library (the key is in the memory of the application, ADR-0102); a
  necessary second user and `CAP_SETUID`/`CAP_SETGID` make each simple use harder. The conflict between security and
  ease of use is written down here and in ADR-0106 (ADR-0002).
- **Question 668 (Q-b), a limit for each caller.** `-max-handlers-per-caller`, default 8, checked in `internal/embed`
  before the queue of the listener (§4.6, step a), by the overlay address of the caller (also for the kind `unknown`).
  Reason: else one permitted caller can take all handlers and fill the queue for all others.
- **Question 668 (Q-c), `magrathea workload leave`.** In release 0.60 (§4.7, step e), with `Instance.Leave`. Reason:
  else a stopped instance stays in the shared name of the class for up to two lifetimes of its certificate.
- **Question 668 (Q-d), the minimal build.** The command is in the full build and in `magrathea-agent` (ADR-0067: the
  local commands of the device). Step b measures the growth of the minimal build and writes it into this plan.
- **Question 662.** Plans 77, 78 and 79 are all in release 0.60.

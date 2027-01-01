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

# The C library libmagrathea-embed

The library `libmagrathea-embed.so.0` puts Nebula and a small agent into the process of an application. The
application is then an instance of a [workload class](workloads.md): a service of the overlay with its own address,
keys and certificate. It needs no root, no TUN device, no agent and no open port on its host. It only accepts
connections: the firewall of the class has no outbound rules.
Use the library only when the application can not run with the agent on its host. Else use a
[service of a device](services.md). For a script or a program without a C binding, use
[magrathea workload run](workload-run.md). This page is for the developer of the application. The admin makes the
class and its tokens ([Workload classes](workloads.md)).

The diagram shows the parts in the process of the application and the connections to the server nodes and to a
caller.

```mermaid
flowchart LR
    caller["Device of a caller"] -->|"overlay: UDP, the policy"| nebula
    subgraph process["Process of the application"]
        app["Application"] -->|"listen, accept"| lib["libmagrathea-embed"]
        lib --> nebula["Nebula (user space)"]
        lib -->|"socket pair for each connection"| app
    end
    lib -->|"HTTPS: enrollment, renewal, configuration"| nodes["Server nodes"]
```

The firewall of Nebula in the process checks each connection against the policy of the class before the library
accepts it. The library gives the identity of the caller only when the class has the option `identity`. But Nebula
runs in the process of the application, also without the option `identity`: the process has the certificate of each
caller (the device name with the login, and all groups) and its underlay address (refer to
[Workload classes](workloads.md)).

The API and the ABI have the version 0. An incompatible change gets a new soname (`.so.1`), also before Magrathea 1.0.

## The platforms

- Linux with glibc 2.34 or newer, on amd64 and arm64. The tests load only the amd64 library: the arm64 library is
  built and checked as a file, but not tested.
- No library for musl (Alpine), macOS, the BSDs or Windows.

## The installation

The release has a tarball for each architecture: `libmagrathea-embed-<version>-linux-<arch>-gnu.tar.gz`, with
`lib/`, `include/` and `lib/pkgconfig/` for the prefix `/usr/local`, the licenses and the notices. There are no deb
or rpm packages: put the library into the image or the package of the application.

```sh
sudo tar -xzf libmagrathea-embed-<version>-linux-amd64-gnu.tar.gz --strip-components=1 -C /usr/local \
  libmagrathea-embed-<version>-linux-amd64-gnu/lib libmagrathea-embed-<version>-linux-amd64-gnu/include
echo /usr/local/lib | sudo tee /etc/ld.so.conf.d/usr-local.conf   # Fedora: /usr/local/lib is not in its path
sudo ldconfig
cc -o app app.c $(pkg-config --cflags --libs libmagrathea-embed)
```

The command takes only `lib/` and `include/`. The licenses, `README.md` and `THIRD_PARTY_NOTICES` stay in the
tarball. Verify the tarball first (refer to [Get the release](../installation.md#get-the-release)): the library runs
with the keys of the instance in the process of the application.

The library is approximately 23 MB: it contains Nebula and the Go runtime.

## The rules of the process

The library contains the Go runtime, and it runs threads of its own. When the process loads the library, the runtime
starts about 6 threads and installs signal handlers for `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGPIPE` and `SIGURG`.

- **Do not fork after the load.** A child after `fork()` without `exec` can not use the Go runtime. In such a child,
  each function that needs Go returns `MAGRATHEA_EMBED_ERR_FORKED` at once. Start the instance in the process that
  accepts the connections.
- **Signals:** a signal handler that the process installs after the load must use `SA_ONSTACK`, and must call the
  handler that was there before it (the handler of Go) for the signals above. A program that is linked with the
  library (`-lmagrathea-embed`) loads it before `main`: all its handlers come after the load. Only a program that
  loads the library with `dlopen` (Python: `ctypes.CDLL`) can install its handlers before. `SIG_IGN` is not a
  handler: it is correct also after the load.
- **SIGPIPE:** a write to a connection that the caller closed gives `SIGPIPE`. Use `send()` with `MSG_NOSIGNAL`, or
  ignore `SIGPIPE` in the process.
- **One library of Magrathea in a process.** Do not load this library and `libmagrathea-serviceid` into one process:
  each one contains a Go runtime, and Go does not support two runtimes in one process. An instance gets the identity
  of its caller from `magrathea_listener_accept`: it does not need the other library.
- The library stays in the process: `dlclose` does not unload it.
- A fatal error of the Go runtime (for example no memory) ends the process. A panic in the library is not fatal: the
  function returns `MAGRATHEA_EMBED_ERR_INTERNAL`.
- All functions are thread-safe.

## The configuration

The header `magrathea_embed.h` has the full API with a comment for each function. An instance needs the join text
of its class and a credential for its first enrollment:

| Mode | The credential | The keys |
|------|----------------|----------|
| A class token (each host) | the join text of `magrathea admin workload token create` (the token is in it), or `config_set_token` | a key directory (`config_set_state_dir`), optionally encrypted |
| A Kubernetes ServiceAccount | the join text of `magrathea admin workload class join` (without a token; it names the class) and `config_set_token_file` (a projected ServiceAccount token; the kubelet renews it) | a key directory, or only in memory |

- **The join text** must be valid for an enrollment: the library verifies its signature against the network and
  refuses it after its end (the error gives the end). A start with a valid certificate in the key directory does not
  need it.
- **The class** in the ServiceAccount mode comes from the join text of the class. `config_set_class` gives it
  when the join text does not name a class; a class in the configuration has priority.
- **The key directory** is an absolute path. The library makes it with the mode 0700 when it does not exist. It
  refuses a directory that another user owns or can open: no bits for others, and bits for the group only when the
  group is a group of the process (for example the `fsGroup` of a pod). It keeps one file `instance` (mode 0600) and
  a lock: a second process with the same directory gets an error. It does not follow a link at these two files, and
  it refuses a file `instance` that is not a regular file of the user with the mode 0600. The parent directories of
  the key directory must not be writable for other users.
- **The encryption** of the key directory: `config_set_wrapping_key` (32 bytes) or `config_set_wrapping_key_file`
  (a file with 32 bytes, for example a credential of systemd: `$CREDENTIALS_DIRECTORY/<name>`). The status then
  shows the keys as `encrypted`.
- **Keys only in memory**: only in the ServiceAccount mode. The instance enrolls again at each start. With a class
  token, the library and the server nodes refuse this mode: a token with more uses would then be necessary at each
  start, and such a token is a long-lived secret.
- **The instance name** (`config_set_instance`, a DNS label): without it, the fixed name of the token, else a name
  that the server node gives (`i-` and 8 characters). In the ServiceAccount mode the name is the pod of the token.
- **The limit of the open connections** (`config_set_max_conns`): default 1024. The connections that wait for
  `magrathea_listener_accept` count too (at most 64 wait for each listener). Over the limit, or with 64 waiting, a
  new connection ends at once.
- **The log** (`config_set_log`): a callback that gets the level and one line for each event (level info and
  higher). Without it, the log goes to stderr.

## The start

`magrathea_embed_start` checks the configuration and the key directory and returns at once. A configuration that is
not valid gives `MAGRATHEA_EMBED_ERR_CONFIG` and a text. The rest runs in the threads of the library:

1. With a valid certificate in the key directory, Nebula starts at once: no server node is necessary. With an expired
   certificate, the library renews it with the key of the instance first.
2. Else the instance enrolls with its credential. The enrollment needs the quorum of the server nodes.
3. After an error, the library tries again: after 5 seconds, then after double the time, at most every 5 minutes.
   `magrathea_embed_status` shows the last error.
4. When Nebula runs, the library renews the certificate after a quarter of its lifetime, follows the configuration of
   the class (a change needs the agreement of a second server node) and reports its status to the server nodes.

Each enrollment uses a use of the token, also when its answer does not come back (the connection broke). When the
library can not write the file `instance`, the status shows the error until a write passes: the instance operates, but
the next start must enroll again. A token with one use is then used up: make a new token.

`magrathea_embed_listen` operates before Nebula runs: the port opens with Nebula, and `magrathea_listener_accept`
waits. `magrathea_embed_wait` waits until Nebula runs.

The status is JSON:

```json
{"enrolled":true,"running":true,"device":"dev_…","name":"web-1.app.home.internal",
 "not_after":"2027-01-01T00:00:00Z","keys":"file","last_error":""}
```

## The connections

`magrathea_listener_accept` gives each connection as one end of a socket pair (`AF_UNIX`, `SOCK_STREAM`, with
`FD_CLOEXEC`). The application uses `read`, `write`, `poll` and its TLS library as with a TCP socket, and closes the
file descriptor when the connection is done. The library copies the data between the socket pair and the connection
of the overlay. When the caller ends its data, the application reads the end (EOF) and can still answer;
`shutdown(fd, SHUT_WR)` ends the data of the application, and the caller can still answer. `close(fd)` ends the
connection of the overlay too (within about one second), also when the caller does not send: its place in
`max_conns` is free again.

The identity of the caller is JSON in the form of the [service identity](service-identity.md):

```json
{"v":1,"network":"<fingerprint>","service":"app","kind":"device","device":"laptop","login":"alice",
 "groups":["staff"]}
```

- The kind is `device` or `node`, or `unknown` when the class has no option `identity`, when the caller is not
  known, or when the server nodes did not send the table of the callers yet (after a start from the key directory).
- The library reports the capability `device/service-identity-cert`. Thus the instance can get the mode
  `certificate`: a caller without a row gets the identity of the certificate of its tunnel (refer to
  [The identity of the caller: a row or the certificate](service-identity-modes.md)). The key directory does not keep
  the rows and the mode.
- `groups` has only the groups of the caller that a rule of the class names.
- When the identity of a caller changes (a new configuration), the library closes the open connections of that
  caller: the application reads the end or an error.
- When a change of the policy removes the rule of a caller, the firewall of Nebula drops the packets of the open
  connections of that caller. The library does not close them: the connection gets no more data. Use a time limit
  for reads in the application.

## The end of an instance

- `magrathea_embed_stop` stops Nebula, the listeners and the open connections, and releases the instance. The key
  directory stays: the next start uses it.
- `magrathea_embed_leave` removes the device of the instance (for example when the application scales down) and
  deletes the keys (the file `instance` of the key directory; the directory and its lock file stay). Then call
  `magrathea_embed_stop`.
- An instance that stops without `leave` stays a device of the class until the server nodes revoke it (refer to
  [The shared name](workloads.md#the-shared-name)).

## C

The example accepts the connections on the port 443 of the overlay. It answers each one with `hello` and the identity
of the caller (JSON). It uses a key directory and a class token in the join text of the file `join.txt`.

<!-- example: example.c -->
```c
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <magrathea_embed.h>

static char *readFile(const char *path) {
	FILE *f = fopen(path, "r");
	if (f == NULL) return NULL;
	static char buf[8192];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';
	return buf;
}

int main(void) {
	signal(SIGPIPE, SIG_IGN); // no SIGPIPE for a closed connection (SIG_IGN is not a handler: also after the load)
	char *join = readFile("join.txt");
	if (join == NULL) return 1;
	magrathea_embed_config *c = magrathea_embed_config_new();
	magrathea_embed_config_set_join(c, join);
	magrathea_embed_config_set_state_dir(c, "/var/lib/app/magrathea");
	magrathea_embed *e;
	char *err;
	int rc = magrathea_embed_start(c, &e, &err);
	magrathea_embed_config_free(c);
	if (rc != MAGRATHEA_EMBED_OK) { // only some errors have a text: err can be NULL
		fprintf(stderr, "start: %s: %s\n", magrathea_embed_strerror(rc), err != NULL ? err : "-");
		magrathea_embed_free(err);
		return 1;
	}
	magrathea_listener *l;
	rc = magrathea_embed_listen(e, 443, &l, &err);
	if (rc != MAGRATHEA_EMBED_OK) {
		fprintf(stderr, "listen: %s: %s\n", magrathea_embed_strerror(rc), err != NULL ? err : "-");
		magrathea_embed_free(err);
		magrathea_embed_stop(e);
		return 1;
	}
	for (;;) {
		int fd;
		char *identity;
		rc = magrathea_listener_accept(l, -1, &fd, &identity);
		if (rc != MAGRATHEA_EMBED_OK) {
			fprintf(stderr, "accept: %s\n", magrathea_embed_strerror(rc));
			break;
		}
		char answer[4200];
		snprintf(answer, sizeof(answer), "hello %s\n", identity);
		send(fd, answer, strlen(answer), MSG_NOSIGNAL);
		magrathea_embed_free(identity);
		close(fd);
	}
	magrathea_listener_close(l);
	magrathea_embed_stop(e);
	return 0;
}
```

A real application parses the identity with its JSON library and decides with the login and the groups.

## Python

The same calls with `ctypes`, for an application without a binding. This example answers with `hello` and only the
login of the caller. The tests only compile this example: the test in a VM
runs another Python program with the same calls.

<!-- example: example.py -->
```python
import ctypes
import json
import os
import socket

lib = ctypes.CDLL("libmagrathea-embed.so.0")
P = ctypes.c_void_p
lib.magrathea_embed_config_new.restype = P
lib.magrathea_embed_config_free.argtypes = [P]
lib.magrathea_embed_config_set_join.argtypes = [P, ctypes.c_char_p]
lib.magrathea_embed_config_set_state_dir.argtypes = [P, ctypes.c_char_p]
lib.magrathea_embed_start.argtypes = [P, ctypes.POINTER(P), ctypes.POINTER(P)]
lib.magrathea_embed_listen.argtypes = [P, ctypes.c_uint16, ctypes.POINTER(P), ctypes.POINTER(P)]
lib.magrathea_listener_accept.argtypes = [P, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(P)]
lib.magrathea_embed_free.argtypes = [P]
lib.magrathea_embed_stop.argtypes = [P]

c = lib.magrathea_embed_config_new()
lib.magrathea_embed_config_set_join(c, open("join.txt", "rb").read().strip())
lib.magrathea_embed_config_set_state_dir(c, b"/var/lib/app/magrathea")
e, err = P(), P()
if lib.magrathea_embed_start(c, ctypes.byref(e), ctypes.byref(err)) != 0:
    raise SystemExit(ctypes.string_at(err.value).decode() if err.value else "start failed")  # err can be NULL
lib.magrathea_embed_config_free(c)
listener = P()
if lib.magrathea_embed_listen(e, 443, ctypes.byref(listener), ctypes.byref(err)) != 0:
    lib.magrathea_embed_stop(e)
    raise SystemExit(ctypes.string_at(err.value).decode() if err.value else "listen failed")
while True:
    fd, identity = ctypes.c_int(), P()
    if lib.magrathea_listener_accept(listener, -1, ctypes.byref(fd), ctypes.byref(identity)) != 0:
        break
    caller = json.loads(ctypes.string_at(identity.value))
    lib.magrathea_embed_free(identity)
    with socket.socket(fileno=fd.value) as conn:
        conn.sendall(f"hello {caller.get('login', '')}\n".encode())
```

## Test an application

The library has no test mode without a network. Test an application with a test network: a class, a token, and a
device of a user with a rule to the class (refer to [Workload classes](workloads.md)).

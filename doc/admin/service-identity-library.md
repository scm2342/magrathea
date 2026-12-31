# The C library libmagrathea-serviceid

The library `libmagrathea-serviceid.so.0` reads and verifies [the identity of the caller](service-identity.md) for a
backend in C, Python, Rust or another language with a C interface. It uses the code of the Go packages
`pkg/serviceid` and `pkg/serviceid/signed`: it has the same checks and the same reason codes.

| The backend | Use |
|-------------|-----|
| One process (threads or an event loop) on the TCP port of a [Kubernetes Service](kubernetes-caller-identity.md#how-a-backend-gets-the-identity) | the library in the mode TCP: it verifies the signed header |
| One process on a loopback TCP port, behind the proxy of a [service of a device](services.md#a-backend-on-a-tcp-port) with the form `signed:` | the library in the mode TCP, with the destination and the start (refer to [A backend on the host of the proxy](service-identity.md#a-backend-on-the-host-of-the-proxy)) |
| One process on a unix socket, behind the proxy of a [service of a device](services.md) or behind [the sidecar](kubernetes-caller-identity.md#the-sidecar) | the library in the mode UNIX, with the check of the sender |
| A server that forks workers (gunicorn, uWSGI, PHP-FPM, a prefork server) | the sidecar, and do not load the library before the fork (refer to [The rules of the process](#the-rules-of-the-process)). For a [service of a device](services.md), a unix socket behind the proxy is simpler (`unix:`) |
| A Go backend | the Go packages, not the library (refer to [Go](service-identity.md#go)) |

The API and the ABI have the version 0. An incompatible change gets a new soname (`.so.1`), also before Magrathea 1.0.

## The platforms

- Linux with glibc 2.34 or newer, on amd64 and arm64 (for example Debian 12 and 13, Ubuntu 22.04 and 24.04, Fedora,
  RHEL 9). The tests load only the amd64 library: the arm64 library is built and checked as a file, but not tested.
- No library for musl (Alpine), armv7, riscv64, macOS, the BSDs or Windows. On Alpine, use the sidecar.

## The installation

The library is in the release, as packages and as a tarball for each architecture:

| Format | The library | For the build of a backend |
|--------|-------------|----------------------------|
| deb (Debian, Ubuntu) | `libmagrathea-serviceid0` (`/usr/lib/<triplet>/libmagrathea-serviceid.so.0`) | `libmagrathea-serviceid-dev` (the header, the link `.so`, the pkg-config file) |
| rpm (Fedora, RHEL) | `libmagrathea-serviceid` (`/usr/lib64/libmagrathea-serviceid.so.0`) | `libmagrathea-serviceid-devel` |
| tarball | `libmagrathea-serviceid-<version>-linux-<arch>-gnu.tar.gz`: `lib/`, `include/`, `lib/pkgconfig/` for the prefix `/usr/local` | the same tarball |

From the [package repositories](../installation.md#the-package-repositories-apt-and-dnf):

```sh
sudo apt install libmagrathea-serviceid-dev     # Debian, Ubuntu; the image of the backend: libmagrathea-serviceid0
sudo dnf install libmagrathea-serviceid-devel   # Fedora; the image of the backend: libmagrathea-serviceid
```

From the tarball:

```sh
sudo tar -xzf libmagrathea-serviceid-<version>-linux-amd64-gnu.tar.gz --strip-components=1 -C /usr/local \
  libmagrathea-serviceid-<version>-linux-amd64-gnu/lib libmagrathea-serviceid-<version>-linux-amd64-gnu/include
echo /usr/local/lib | sudo tee /etc/ld.so.conf.d/usr-local.conf   # Fedora: /usr/local/lib is not in its path
sudo ldconfig
```

Build a backend with pkg-config: `cc -o server server.c $(pkg-config --cflags --libs libmagrathea-serviceid)`.
The tarball and the packages have the licenses and `THIRD_PARTY_NOTICES` (the Go modules and the parts of the C
runtime in the library). The release has the SBOM `libmagrathea-serviceid-<version>.cdx.json`: the Go modules, the
parts of the C runtime in the library (`libgcc` of GCC, `glibc` for `libc_nonshared.a`), and the C toolchain of the
build (GCC, the GNU C Library, binutils) with their versions.

## The rules of the process

The library contains the Go runtime. When the process loads the library, the runtime starts about 6 threads and
installs signal handlers for `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGPIPE` and `SIGURG`. Obey these rules:

- **Do not fork after the load.** A child after `fork()` without `exec` can not use the Go runtime: it hangs. In such a
  child, each function that needs Go returns `MAGRATHEA_SERVICEID_ERR_FORKED` at once. Do not load the library in a
  process that later forks workers: gunicorn with `--preload`, uWSGI, PHP-FPM, a prefork server. Use the sidecar for
  these servers. A worker that loads the library itself after the fork, and does not fork again, can use it.
- **gunicorn:** do not use `--preload`, and do not import the library in the configuration file. gunicorn reads the
  connection itself and does not give the header to the application: a WSGI application can not read the identity.
  Use a server that reads the header before the HTTP request (as in [the Python example](#python)), behind the sidecar
  or directly on the TCP port.
- **Signals:** a signal handler that the process installs after the load must use `SA_ONSTACK`, and must call the
  handler that was there before it (the handler of Go) for the signals above. Install the handlers first, then load
  the library. In Python, call `signal.signal` before `ctypes.CDLL`: the handlers of the module `signal` do not use
  `SA_ONSTACK`.
- **One library of Magrathea in a process.** Do not load this library and `libmagrathea-embed` into one process: each
  one contains a Go runtime, and Go does not support two runtimes in one process. An instance of a workload class gets
  the identity of its caller from `magrathea_listener_accept` of `libmagrathea-embed` (refer to
  [The C library libmagrathea-embed](workload-library.md)); a verifier of a signed identity runs in another process.
- The library stays in the process: `dlclose` does not unload it.
- A fatal error of the Go runtime (for example no memory) ends the process. A panic in the library is not fatal:
  the function returns `MAGRATHEA_SERVICEID_ERR_INTERNAL`.
- The runtime reads the environment variables `GODEBUG`, `GOGC` and `GOMAXPROCS`.
- All functions are thread-safe.

## The API

The header `magrathea_serviceid.h` has the full API with a comment for each function. All function names start with
`magrathea_serviceid_`; the short names below leave this out.

You need these values:

- For a [service of a device](services.md#the-identity-of-the-caller): `magrathea services identity <service>` on the
  host prints the network fingerprint, the field `service`, the chain file, the destination of each port and the
  sender user (`magrathea-services`).
- For a Kubernetes Service: refer to [The sidecar](kubernetes-caller-identity.md#the-sidecar). Only the chain comes from
  the ConfigMap `magrathea-identity`. **Write the network fingerprint and the field `service` literally into the
  configuration of the backend: do not read the pin from the ConfigMap that it verifies.**

The common path:

1. Make a policy: `policy_new`.
2. Set the values: `policy_set_network`, `policy_set_service` and, in the mode TCP, `policy_set_chain` (refer to
   [The settings of the policy](#the-settings-of-the-policy)).
3. Check the policy: `policy_check` gives an error of the configuration, for example of the chain, before the first
   connection.
4. For each connection, read the header: `magrathea_serviceid_accept(fd, policy, &identity)`. A negative status code:
   close the connection (refer to [The status codes](#the-status-codes)).
5. Read the identity with the accessors, then release it with `identity_free`. **Do not authorize a caller when
   `identity_attributable` is `0`: the kind `unknown` is not a confirmed caller.**

### The settings of the policy

| Function | Content |
|----------|---------|
| `policy_set_mode` | `MAGRATHEA_SERVICEID_MODE_TCP` (the default: the signed header) or `MAGRATHEA_SERVICEID_MODE_UNIX` (the header of a unix socket, without `0xE1`) |
| `policy_set_network` | the pinned network fingerprint (64 hex digits), necessary |
| `policy_set_service` | the field `service`, necessary, in both modes: `<service>.<device>` for a service of a device, `<service>.<namespace>.<cluster>` for a Kubernetes Service |
| `policy_set_chain` | the content of the chain file, necessary in the mode TCP |
| `policy_add_prefix` | a permitted source prefix behind a NAT (optional; with a prefix, a header is valid once at each replica, refer to [The checks of the reader](service-identity.md#the-checks-of-the-reader)) |
| `policy_add_destination` | an address that the proxy connects to, for example `127.0.0.1:8080` (necessary for a backend on the host of the proxy) |
| `policy_set_start` | the Unix time after `listen()` (necessary for a backend on the host of the proxy) |
| `policy_set_sender_uid` | the uid of the sender, necessary in the mode UNIX (refer to [The mode UNIX](#the-mode-unix)) |
| `policy_set_test_anchor` | `1`: accept the test network of `magrathea-serviceid testheader` (only for tests) |

After the first use, the policy can not change, except the chain. `policy_set_chain` replaces the chain only with a
valid chain. Read the chain file again each few seconds: the kubelet changes the file of a ConfigMap volume, and the
agent of a host replaces its file.

### The identity

The accessors: `identity_kind`, `identity_device`, `identity_node`, `identity_login`, `identity_group_count` and
`identity_group`, `identity_source`, `identity_network`, `identity_service`.

- The strings live until `identity_free`. An absent field is `""`.
- `identity_json` gives the identity as one JSON object: the value of the TLV `0xE0` (refer to [The TLV
  0xE0](service-identity-format.md#the-tlv-0xe0)), without the addresses. Use it to give the identity to another part of
  the application.

### The mode UNIX

**The header of a unix socket has no signature, so the check of the sender uid is the only control.**

- Set `policy_set_sender_uid`: the user `magrathea-services`, or the uid of the sidecar. Without it, the policy is not
  complete (`ERR_POLICY`).
- `accept` checks the sender itself.
- `read` (below) checks the uid that `policy_set_peer_fd` got from the socket, and refuses a read without it
  (`ERR_PEER`).
- `magrathea_serviceid_check_peer(fd, uid)` is for an event loop that checks the sender before the first read.

### An event loop

`magrathea_serviceid_read(buf, len, policy, &consumed, &need, &identity)` reads the header from a buffer instead of
the socket.

- `MAGRATHEA_SERVICEID_NEED_MORE`: read more bytes until the buffer has `need` bytes.
- The data of the application starts after `consumed` bytes.
- Give the remote address with `policy_set_peer_fd` or `policy_set_peer_address` on a copy of the policy
  (`policy_dup`: one copy for each connection, the same replay cache).

`accept`, in contrast, reads exactly the header from the socket, in at most 10 seconds, and gets the remote address
itself. The data after the header stays in the socket.

### The status codes

`MAGRATHEA_SERVICEID_OK` gives the identity. For each negative code, close the connection.
`magrathea_serviceid_reason(code)` gives the reason code (for example `clock`) for the log, and
`magrathea_serviceid_strerror(code)` a static text.

| Status code | Value | Meaning |
|-------------|-------|---------|
| `MAGRATHEA_SERVICEID_OK` | 0 | the identity is in `*out` |
| `MAGRATHEA_SERVICEID_NEED_MORE` | 1 | `read`: the buffer has not the full header |
| `ERR_INVALID_ARGUMENT` | -1 | a NULL pointer, a buffer over `MAGRATHEA_SERVICEID_MAX_HEADER`, a value that is not valid |
| `ERR_INTERNAL` | -2 | an error in the library |
| `ERR_FORKED` | -3 | a call in a child after `fork()` without `exec` |
| `ERR_IO` | -4 | `accept`: the read failed, or the connection closed before the end of the header |
| `ERR_TIMEOUT` | -5 | `accept`: the header did not come in 10 seconds |
| `ERR_PEER` | -6 | the sender has another uid (`check_peer`, the mode UNIX), or `read` in the mode UNIX has no uid of the peer |
| `ERR_POLICY` | -7 | the policy has no network or no service, or it is in use and can not change |
| `ERR_BAD_HEADER` to `ERR_BEFORE_START` | -20 to -32 | a refused header: the reason codes of [The checks of the reader](service-identity.md#the-checks-of-the-reader) |

The names of the error codes start with `MAGRATHEA_SERVICEID_`.

## Test a backend

`magrathea-serviceid testheader -out <folder>` writes a header for each reason code with the keys of a test network
(refer to [Test a backend](kubernetes-caller-identity.md#test-a-backend); the command is only in the image
`magrathea-k8s` for amd64). Set `policy_set_test_anchor(policy, 1)` and the chain file of the folder in the tests. The
headers are valid for 30 seconds.

## C

A TCP server with a thread for each connection (the mode TCP). The check `serviceid-lib-abi` of Magrathea builds and
runs this example.

<!-- example: serviceid-server.c -->
```c
// serviceid-server: a TCP backend of a Kubernetes Service with the identity of the caller (the mode TCP).
// Build: cc -o serviceid-server serviceid-server.c $(pkg-config --cflags --libs libmagrathea-serviceid) -lpthread
// Run:   serviceid-server [-test] <port> <network fingerprint> <service> <chain file> [<permitted prefix>]
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <magrathea_serviceid.h>

static magrathea_serviceid_policy *policy;

static void *serve(void *arg) {
	int fd = (int)(intptr_t)arg;
	magrathea_serviceid_identity *id = NULL;
	int rc = magrathea_serviceid_accept(fd, policy, &id);
	if (rc != MAGRATHEA_SERVICEID_OK) {
		const char *reason = magrathea_serviceid_reason(rc);
		fprintf(stderr, "refused: %s\n", reason ? reason : magrathea_serviceid_strerror(rc));
		close(fd);
		return NULL;
	}
	char reply[512];
	if (magrathea_serviceid_identity_attributable(id))
		snprintf(reply, sizeof reply, "hello %s on %s%s\n", magrathea_serviceid_identity_login(id),
		         magrathea_serviceid_identity_device(id), magrathea_serviceid_identity_node(id));
	else
		snprintf(reply, sizeof reply, "hello, unknown caller\n");
	for (size_t i = 0; i < magrathea_serviceid_identity_group_count(id); i++)
		fprintf(stderr, "group: %s\n", magrathea_serviceid_identity_group(id, i));
	magrathea_serviceid_identity_free(id);
	// The data of the application starts here.
	if (write(fd, reply, strlen(reply)) < 0) perror("write");
	close(fd);
	return NULL;
}

static uint8_t *readFile(const char *path, size_t *len) {
	FILE *f = fopen(path, "rb");
	if (f == NULL) return NULL;
	uint8_t *b = malloc(1 << 20);
	*len = fread(b, 1, 1 << 20, f);
	fclose(f);
	return b;
}

int main(int argc, char **argv) {
	int test = argc > 1 && strcmp(argv[1], "-test") == 0;
	argv += test;
	argc -= test;
	if (argc < 5) {
		fprintf(stderr, "usage: serviceid-server [-test] <port> <network> <service> <chain file> [<prefix>]\n");
		return 2;
	}
	size_t chainLen = 0;
	uint8_t *chain = readFile(argv[4], &chainLen);
	if (chain == NULL) {
		perror(argv[4]);
		return 1;
	}
	policy = magrathea_serviceid_policy_new();
	magrathea_serviceid_policy_set_network(policy, argv[2]);
	magrathea_serviceid_policy_set_service(policy, argv[3]);
	magrathea_serviceid_policy_set_chain(policy, chain, chainLen);
	free(chain);
	if (argc > 5) magrathea_serviceid_policy_add_prefix(policy, argv[5]);
	if (test) magrathea_serviceid_policy_set_test_anchor(policy, 1);
	int rc = magrathea_serviceid_policy_check(policy);
	if (rc != MAGRATHEA_SERVICEID_OK) {
		fprintf(stderr, "the policy: %s\n", magrathea_serviceid_strerror(rc));
		return 1;
	}
	int l = socket(AF_INET6, SOCK_STREAM, 0);
	int on = 1, off = 0;
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	setsockopt(l, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
	struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)atoi(argv[1]))};
	if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 128) != 0) {
		perror("listen");
		return 1;
	}
	fprintf(stderr, "listening on port %s\n", argv[1]);
	for (;;) {
		int fd = accept(l, NULL, NULL);
		if (fd < 0) continue;
		pthread_t t;
		if (pthread_create(&t, NULL, serve, (void *)(intptr_t)fd) != 0) {
			close(fd);
			continue;
		}
		pthread_detach(t);
	}
}
```

- The listener accepts IPv4 and IPv6. `accept` of the library unmaps an IPv4-mapped remote address.
- A real backend also reads the chain file again (for example each 10 seconds) and gives it to
  `policy_set_chain`.

## Python

The module `ctypes` of the standard library loads the library. The example is a server with a thread for each
connection: in the mode TCP on a port, or in the mode UNIX on a unix socket behind the sidecar. The check
`serviceid-lib-abi` runs it in both modes.

<!-- example: serviceid_server.py -->
```python
"""serviceid_server: a backend with the identity of the caller (libmagrathea-serviceid through ctypes).

Run: python3 serviceid_server.py --network <fingerprint> --service <service> --chain <file>
         (--port <port> [--prefix <prefix>]
          | --unix <path> --sender-uid <uid of the sidecar> [--socket-group <gid of the sidecar>]) [--test]
"""
import argparse
import ctypes
import os
import socket
import socketserver
import threading

lib = ctypes.CDLL("libmagrathea-serviceid.so.0")
P = ctypes.c_void_p
lib.magrathea_serviceid_policy_new.restype = P
for name in ("network", "service"):
    getattr(lib, f"magrathea_serviceid_policy_set_{name}").argtypes = [P, ctypes.c_char_p]
lib.magrathea_serviceid_policy_add_prefix.argtypes = [P, ctypes.c_char_p]
lib.magrathea_serviceid_policy_set_chain.argtypes = [P, ctypes.c_char_p, ctypes.c_size_t]
lib.magrathea_serviceid_policy_set_mode.argtypes = [P, ctypes.c_int]
lib.magrathea_serviceid_policy_set_sender_uid.argtypes = [P, ctypes.c_uint]
lib.magrathea_serviceid_policy_set_test_anchor.argtypes = [P, ctypes.c_int]
lib.magrathea_serviceid_policy_check.argtypes = [P]
lib.magrathea_serviceid_accept.argtypes = [ctypes.c_int, P, ctypes.POINTER(P)]
lib.magrathea_serviceid_reason.restype = ctypes.c_char_p
lib.magrathea_serviceid_strerror.restype = ctypes.c_char_p
lib.magrathea_serviceid_identity_free.argtypes = [P]
lib.magrathea_serviceid_identity_attributable.argtypes = [P]
for name in ("kind", "device", "node", "login"):
    f = getattr(lib, f"magrathea_serviceid_identity_{name}")
    f.argtypes, f.restype = [P], ctypes.c_char_p
lib.magrathea_serviceid_identity_group_count.argtypes = [P]
lib.magrathea_serviceid_identity_group_count.restype = ctypes.c_size_t
lib.magrathea_serviceid_identity_group.argtypes = [P, ctypes.c_size_t]
lib.magrathea_serviceid_identity_group.restype = ctypes.c_char_p
MODE_TCP, MODE_UNIX = 1, 2


def error(rc):
    reason = lib.magrathea_serviceid_reason(rc)
    return (reason or lib.magrathea_serviceid_strerror(rc)).decode()


def read_identity(policy, sock):
    """Reads the header of the connection: a dict, or an exception (then close the connection)."""
    out = P()
    rc = lib.magrathea_serviceid_accept(sock.fileno(), policy, ctypes.byref(out))
    if rc != 0:
        raise PermissionError(error(rc))
    try:
        get = lambda n: getattr(lib, f"magrathea_serviceid_identity_{n}")(out).decode()  # noqa: E731
        n = lib.magrathea_serviceid_identity_group_count(out)
        return {"attributable": bool(lib.magrathea_serviceid_identity_attributable(out)), "kind": get("kind"),
                "device": get("device"), "node": get("node"), "login": get("login"),
                "groups": [lib.magrathea_serviceid_identity_group(out, i).decode() for i in range(n)]}
    finally:
        lib.magrathea_serviceid_identity_free(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--chain")
    ap.add_argument("--port", type=int)
    ap.add_argument("--prefix")
    ap.add_argument("--unix")
    ap.add_argument("--sender-uid", type=int)
    ap.add_argument("--socket-group", type=int)
    ap.add_argument("--test", action="store_true")
    args = ap.parse_args()
    if args.unix and args.sender_uid is None:
        # The header of a unix socket has no signature: the check of the sender is the control.
        ap.error("--unix needs --sender-uid (the uid of the sidecar)")

    policy = lib.magrathea_serviceid_policy_new()
    lib.magrathea_serviceid_policy_set_mode(policy, MODE_UNIX if args.unix else MODE_TCP)
    if args.unix:
        lib.magrathea_serviceid_policy_set_sender_uid(policy, args.sender_uid)
    lib.magrathea_serviceid_policy_set_network(policy, args.network.encode())
    lib.magrathea_serviceid_policy_set_service(policy, args.service.encode())
    if args.test:
        lib.magrathea_serviceid_policy_set_test_anchor(policy, 1)
    if args.prefix:
        lib.magrathea_serviceid_policy_add_prefix(policy, args.prefix.encode())

    def load_chain():
        with open(args.chain, "rb") as f:
            data = f.read()
        return lib.magrathea_serviceid_policy_set_chain(policy, data, len(data))

    if args.chain:
        load_chain()
    rc = lib.magrathea_serviceid_policy_check(policy)
    if rc != 0:
        raise SystemExit(f"the policy: {error(rc)}")

    if args.chain:
        # The kubelet changes the file of the ConfigMap: read it again each 10 seconds (a bad chain keeps the old).
        def reload():
            rc = load_chain()
            if rc != 0:
                print("the new chain is refused:", error(rc), flush=True)
            threading.Timer(10, reload).start()
        threading.Timer(10, reload).start()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                ident = read_identity(policy, self.request)
            except PermissionError as e:
                print("refused:", e, flush=True)
                return
            name = f"{ident['login']} on {ident['device'] or ident['node']}" if ident["attributable"] else "unknown"
            print("caller:", ident, flush=True)
            # The data of the application starts here.
            self.request.sendall(f"hello {name}\n".encode())

    if args.unix:
        if args.socket_group is not None:
            # The folder: only the backend writes it, the group of the sidecar (the fsGroup) can get to the socket.
            folder = os.path.dirname(args.unix)
            os.makedirs(folder, mode=0o750, exist_ok=True)
            os.chown(folder, -1, args.socket_group)
            os.chmod(folder, 0o750)
        if os.path.exists(args.unix):
            os.unlink(args.unix)
        server = socketserver.ThreadingUnixStreamServer(args.unix, Handler)
        # The sidecar has another uid: it needs the write permission on the socket. The folder limits who gets to
        # it, and the check of the uid of the sender (--sender-uid) is the control.
        os.chmod(args.unix, 0o666)
    else:
        server = socketserver.ThreadingTCPServer(("0.0.0.0", args.port), Handler)
    server.daemon_threads = True
    print("listening", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
```

- `ctypes` releases the lock of the interpreter during each call: `accept` of one connection does not stop the other
  threads.
- Behind the sidecar (the mode UNIX), `--sender-uid` is the uid of the sidecar, and `--socket-group` its group (the
  `fsGroup`; both 10001 in [the Deployment](kubernetes-caller-identity.md#a-deployment-with-the-sidecar)), for example
  `--unix /run/magrathea/app/magrathea.sock --sender-uid 10001 --socket-group 10001`. The example makes the folder
  with the mode `0750` and that group, and gives the socket the mode `0666`. The chain is not necessary. Without
  `--sender-uid`, the example does not start.
- Do not use `socket.socket.makefile` or another reader on the connection before `accept`: the header must come out
  of the socket first.

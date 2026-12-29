# The identity of the caller: the format for a backend

The proxy of a [service of a device](services.md) sends each connection from the overlay to a local backend. When the
backend is on a unix socket, the proxy also gives the identity of the caller: the device or the server node, the
login of the user of the device, and the groups of the caller that the audience of the service names. A backend can
then make a decision by user or by group, and write the user into its log, without a login of its own. A backend on a
TCP port gets the identity only in [the signed header](#the-signed-header-on-a-tcp-port).

The diagram shows one connection to a backend on a unix socket, and where each check is:

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy of the service
    participant S as Supervisor
    participant B as Backend (unix socket)
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)
    P->>S: Request a connection to the backend of the port
    Note over S: Check the path again: no symbolic link, the owners of the directories
    S->>B: Connect
    Note over S: Check: the listener has the recorded uid
    S-->>P: Give the connection
    Note over B: Check: the peer has the uid of magrathea-services
    Note over P: Find the caller in the table of the callers<br/>Compare the row with the certificate of the tunnel
    alt the certificate confirms the row
        Note over P: kind device or node, the login, the groups
    else no row, a difference, or a service without the table (no option identity, no audience own)
        Note over P: kind unknown
    end
    P->>B: Header (TLV 0xE0, v 1)
    Note over B: Check: the header obeys the rules of a reader<br/>Decide by user or by group
    C->>B: Data, through the proxy
    B-->>C: Data, through the proxy
```

This page is the format for the authors of a backend. The Go package `github.com/scm2342/magrathea/pkg/serviceid`
reads and checks it. For other languages, use the C library
[libmagrathea-serviceid](service-identity-library.md), or the rules of this page. A backend on a TCP port can not use
the check of the sender: for it, the header has a signature ([the signed header](#the-signed-header-on-a-tcp-port)),
and the Go package `github.com/scm2342/magrathea/pkg/serviceid/signed` and the C library verify it.

The API and the format have the version 0: there is no promise of compatibility before Magrathea 1.0.

## When the backend gets the identity

The form of the backend selects what it gets (refer to [The local backends](services.md#the-local-backends)):

| The backend | The backend gets | The check of the backend |
|-------------|------------------|--------------------------|
| a unix socket (`unix:<path>`): recommended | this header, without a TLV `0xE1` | the uid of the sender (below) |
| a loopback TCP port with the form `signed:<address>` | [the signed header](#the-signed-header-on-a-tcp-port): this header and a TLV `0xE1` | the signature, the destination and the start |
| a loopback TCP port without `signed:` | no header and no identity | none |
| a Kubernetes Service with the option `identity=` | the signed header | the signature ([Kubernetes Services](kubernetes.md#the-identity-of-the-caller)) |

- Each local process can connect to a loopback port and write a false header. Thus a header on a TCP port without a
  verified signature proves nothing.
- A backend on a unix socket gets the header at the start of **each** connection, also when the proxy can not confirm
  the caller. Then the kind is `unknown`. A connection without the header is never a connection of the proxy.
- The supervisor of the proxies (the user `magrathea-services`) connects to the socket. The proxy of the service
  itself can not open a unix socket: a seccomp filter refuses `AF_UNIX` sockets and io_uring.

## The state of the identity

The lists of the admins show the effective identity of the caller with the same words for each kind: a service of a
device (each identity on a host), a Kubernetes Service and a [workload class](workloads.md).

| State | Content |
|-------|---------|
| `off` | the option does not permit it: the backend gets the kind `unknown` (or a signed header without the identity) |
| `on (active)` | the host has the table of the callers |
| `on (waits: <reason>)` | the option permits it, but the host has no table. The reasons: a feature gate (`services/identity`, `k8s/identity`), the capability of the host (its agent or proxy is too old), more callers than the limit, and for Kubernetes the annotation of the Service |

- `magrathea admin service list` shows it after each identity of a service, the web GUI in the column of the state,
  and MCP in `identity_state` (`list_services`, `list_workload_classes`).
- **The limit**: a table has at most 2000 callers. When the callers are more, the host gets no table, and the state
  is `on (waits: more callers than the limit)`. The table is never cut: a cut table would give `unknown` to some
  callers by chance. For a Kubernetes Service, the review also refuses a change that gives it more callers.
- **A stored table**: only a host with the keys of an agent keeps the table on its disk. The agent of a device keeps
  the tables of its services with its state, and the proxies use them after a restart without a server node. A
  Kubernetes proxy and an instance of a workload class do not keep the table: after a restart, each caller is
  `unknown` until the first configuration that a second server node confirms.

## The header

The header is a header of the PROXY protocol version 2, with one TLV of the type `0xE0`. All numbers are big-endian.

| Bytes | Content |
|-------|---------|
| 0 to 11 | The signature `0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A`. |
| 12 | `0x21`: the version 2 and the command PROXY. The proxy never sends the command LOCAL. |
| 13 | The family: `0x11` (TCP over IPv4), `0x21` (TCP over IPv6), or `0x00` (no addresses). |
| 14 and 15 | The length of the rest of the header (the addresses and the TLVs). |
| 16 and more | The addresses: for `0x11`, the source address (4 bytes), the destination address (4 bytes), the source port and the destination port (2 bytes each); for `0x21`, the same with addresses of 16 bytes; for `0x00`, none. |
| after the addresses | The TLVs: each has a type (1 byte), a length (2 bytes) and the value. |

The source address and port are the overlay address and port of the caller. The destination is the overlay address
and port of the service. An IPv4 address is never in the family `0x21`.

## The TLV 0xE0

The value of the TLV `0xE0` is a JSON object in UTF-8, at most 8192 bytes:

```json
{"v":1,"network":"<fingerprint>","service":"gitlab.web1","kind":"device",
 "device":"laptop","login":"anna","groups":["dev","ops"]}
```

| Field | Content |
|-------|---------|
| `v` | The version of the value: `1`. |
| `network` | The fingerprint of the network. |
| `service` | The name of the service with its place, the same on each transport: `<service>.<device>` for a service of a device, `<service>.<namespace>.<cluster>` for a Kubernetes Service (refer to [The signed header](#the-signed-header-on-a-tcp-port)). |
| `kind` | `device`, `node` or `unknown`. |
| `device` | The device name of the caller. Only for the kind `device`. |
| `node` | The name of the server node. Only for the kind `node`. The certificate of a server node has its ID, not its name: the name comes from the table of the network. |
| `login` | The login of the user of the device. Only for the kind `device`; not there for a device of a profile. |
| `groups` | The groups of the caller that a rule of the policy for this service names. Not there when there is none. |

- `unknown` has only `v`, `network`, `service` and `kind`. The proxy could not confirm the caller: for example, the
  certificate of the tunnel does not agree with the table of the network, or the service does not have the option
  `identity`. Do not read `unknown` as a user with fewer rights. Read it as "no user".
- `unknown` has many causes, and the backend can not see the cause. The log of the proxy has it. The transports
  differ in one case: when the proxy has no valid statement for its signing key, a backend on a TCP port gets a signed
  header with only the addresses, and its reader closes the connection. A backend on a unix socket gets `unknown` in
  each case: it can decide to admit the connection as "no user".
- The proxy never cuts the list of the groups. When the value is too long, the kind is `unknown`.
- The groups are the groups of the audience of the service only. The value never has all groups of the caller.

## The rules of a reader

A reader must refuse the connection (close it, and send no byte to the application) when one of these is true:

- The signature is wrong, or the version is not 2.
- The command is not PROXY (for example LOCAL).
- The family is not `0x11`, `0x21` or `0x00`, or the address block is shorter than its family needs.
- The length is over 11486 bytes (the addresses of the family unix, one TLV of the identity, one TLV `0xE1` and 1024
  bytes for other TLVs).
- A TLV is longer than the rest of the header.
- There is no TLV `0xE0`, or there are two.
- There are two TLVs `0xE1`, or a TLV `0xE1` is longer than 2048 bytes.
- The value is longer than 8192 bytes, is not UTF-8, or is not one JSON object.
- The object has a field that this page does not name, or `v` is not `1`.
- There is a TLV `0xE1`: the header is a signed header, and only a reader of the signed header takes it (below).
- `kind` is not `device`, `node` or `unknown`.
- `network` or `service` is empty.
- A `device` has no `device` field, or has a `node` field.
- A `node` has no `node` field, or has a `device` or a `login` field.
- An `unknown` has a `device`, `node`, `login` or `groups` field.
- A string has a control character, a group is empty, or a group is in the list two times.

A reader skips the TLVs of other types. It reads the header with a time limit (the Go package: 10 seconds), and it
reads no byte after the header for the header.

## The check of the sender

A backend must check that the peer of each connection is the user `magrathea-services`, before it reads the header:

- On Linux, read the peer credentials of the connected socket (`SO_PEERCRED`), and compare the uid with the uid of
  `magrathea-services`. Use the number, not the name: in a container, a name can have another uid.
- Get the number with `id -u magrathea-services`. Give it to the backend in its configuration.

The supervisor of the proxies does a check too: the owner of the socket (the uid of the process that listens) must be
the owner that the host recorded for the backend. The recorded owner is the user who joined the host through the
agent socket, when that user is not root (also on a device of a profile, and also when root sets the backend). Else
it is the user who sets the backend (root: 0). With a systemd socket unit, systemd makes the socket: the owner is
root. Such a backend works only on a host that root joined (for example with `sudo magrathea-join`), set as root.

Thus the owner of the listener and the user who joined the host must agree:

- On a host that root joined, a backend that does not run as root uses a systemd socket unit. A Go backend uses
  `serviceid.FileListener` on that socket (refer to [Go with a socket of systemd](#go-with-a-socket-of-systemd)).
- On a host that a user joined through the agent socket, the backend runs as that user and makes its own socket, for
  example with `serviceid.Listen`.

### A backend without code for the check

A backend that you can not change (for example nginx or a Python server) can not check the peer credentials. Use a
second control: a socket directory that only the application and the supervisor of the proxies can open.

```ini
# /etc/tmpfiles.d/myapp.conf: the directory for the socket
d /run/myapp 0750 root magrathea-services -
```

```ini
# /etc/systemd/system/myapp-magrathea.socket
[Unit]
Description=The socket of myapp for the proxy of its Magrathea service

[Socket]
ListenStream=/run/myapp/magrathea.sock
SocketUser=myapp
SocketGroup=magrathea-services
SocketMode=0660
DirectoryMode=0750

[Install]
WantedBy=sockets.target
```

- The directory has the owner root, the group `magrathea-services` and the mode `0750`: other local users can not
  open the socket. The supervisor of the proxies is in the group `magrathea-services` (the unit `magrathea-services`
  has `SupplementaryGroups=magrathea-services`). Do not give the socket or the directory to all users (for example
  the mode `0666`): a backend without the check then accepts a false header from each local user.
- `DirectoryMode` applies only when systemd makes the directory; the line of tmpfiles.d makes it with the correct
  owner and group first. The supervisor refuses a directory that a user other than root or the recorded owner owns.
- systemd listens on the socket and gives it to `myapp`: the owner of the listener is root. The application must use
  the socket as it is: a new `listen(2)` on it makes the application the listener, and the supervisor then refuses
  the socket ("not the recorded owner"). On a host that root joined, set the backend as root:
  `sudo magrathea services backend <service> <port>=unix:/run/myapp/magrathea.sock`. On a host that another user
  joined through the agent socket, the recorded owner is always that user: a socket of systemd does not agree.
- The backend must still read the header and refuse each connection without a valid header.
- A Go backend with the check uses the same socket unit with `serviceid.FileListener` (refer to
  [Go with a socket of systemd](#go-with-a-socket-of-systemd)). The check of the uid then is a third control. The
  owner of the socket file can also be root (`SocketUser=root`).

## Go

```go
// The values of `magrathea services identity <service>` on the host of the service.
policy := serviceid.Policy{
	ProxyUID: 993, // id -u magrathea-services
	Network:  "<fingerprint>",
	Service:  "gitlab.web1",
}
l, err := serviceid.Listen("/run/myapp/magrathea.sock", policy)
if err != nil {
	log.Fatal(err)
}
type key struct{}
srv := &http.Server{
	Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(key{}).(net.Conn)
		id, err := serviceid.From(c)
		if err != nil || !id.Attributable() || !slices.Contains(id.Groups, "ops") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "hello %s on %s\n", id.Login, id.Device)
	}),
	// The connection goes into the context. Do not call From here: Serve calls ConnContext before the next Accept.
	ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, key{}, c)
	},
}
log.Fatal(srv.Serve(l))
```

- The policy needs all three values: `Listen` refuses an empty network or service. A header for another network or
  another service closes the connection.
- `serviceid.Listen` checks the peer credentials in `Accept` and closes each connection of another uid. It gives the
  socket the mode `0666`, independent of the umask: the supervisor has another uid, and a connect needs the write
  permission. The check of the uid is the control. The directory of the socket must let the user
  `magrathea-services` through (for example the mode `0755`).
- The server reads the request after the header: the first Read of the connection reads the header (with a time
  limit). After a header that is not valid, the connection is closed, and the handler does not run.
- A read deadline that the server sets (`SetDeadline`, `SetReadDeadline`) also applies to the read of the header,
  and it stays after the header.
- `serviceid.From` gives the identity of the connection.
- `Attributable` is false for the kind `unknown`.
- `RemoteAddr` of the connection is the overlay address of the caller.

### Go with a socket of systemd

On a host that root joined, a backend that runs as another user gets its socket from a systemd socket unit (refer to
[A backend without code for the check](#a-backend-without-code-for-the-check)). `serviceid.FileListener` gives that
listener the same `Accept` as `serviceid.Listen`:

```go
fl, err := net.FileListener(os.NewFile(3, "magrathea.sock")) // the first socket of systemd
if err != nil {
	log.Fatal(err)
}
ul, ok := fl.(*net.UnixListener)
if !ok {
	log.Fatal("descriptor 3 is not a unix socket")
}
l, err := serviceid.FileListener(ul, policy) // the policy as in the example above
if err != nil {
	log.Fatal(err)
}
// The server as in the example above: srv.Serve(l).
```

- The service unit of the backend has the name of the socket unit (for example `myapp-magrathea.service`) and
  `User=` of the application. systemd starts it at the first connection and gives it the socket as the descriptor 3.
- `serviceid.FileListener` checks the peer credentials in `Accept`, reads the header and closes each connection
  without a valid header or with another network or service, as `serviceid.Listen` does. `serviceid.From` gives the
  identity.
- It does not change the mode of the socket, and `Close` does not remove the socket file: systemd owns them. The
  mode `0660` and the group `magrathea-services` of the socket unit stay.
- The backend must not listen on the socket again. The owner of the listener stays root, and the supervisor accepts
  it when root set the backend.

## The signed header on a TCP port

A backend on a TCP port can get a connection from each process that can connect to the port, for example each pod of
a Kubernetes cluster or each process of a host. The check of the sender is not possible there. The signed header
proves that the proxy wrote it: the proxy has a signing key, and a server node signed a statement for that key.

The diagram shows one connection to a backend on a loopback TCP port of the host (the form `signed:`), and where each
check is. For a Kubernetes Service, refer to
[How a backend gets the identity](kubernetes.md#how-a-backend-gets-the-identity).

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy of the service
    participant A as Agent of the host
    participant B as Backend (127.0.0.1:8080, verifier)
    Note over B: At the start: open the port, then set the start of the policy
    A->>B: Write the chain file (/var/lib/magrathea-identity/chain)
    Note over B: Load the chain file again (for example each 10 s)<br/>Verify it from the pinned fingerprint
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)<br/>Compare the certificate with the table of the callers
    P->>B: TCP connection from 127.0.0.1 to 127.0.0.1:8080
    P->>B: Signed header (0xE0, 0xE1)<br/>without a valid statement: only the addresses
    Note over B: Statement: a server node of the newest manifest signed it<br/>Signature: made with the key of the statement<br/>Network, service and time agree<br/>src is the remote address<br/>dst is a destination of the policy<br/>Time after the start, header not used before
    alt a check fails (also a header with only the addresses)
        B--xP: Close the connection (reason code in the log)
    else all checks pass
        Note over B: Decide by user or by group
        C->>B: Data, through the proxy
    end
```

The signed header is the header of this page with two changes:

- The value of the TLV `0xE0` is the same, with `"v":1`. A reader of a unix socket refuses a header with a TLV `0xE1`:
  a backend on a unix socket does not take a header that needs a proof. The signed header is not compatible with
  release 0.57 or older in both directions: a reader of release 0.57 refuses it, and a reader refuses the value with
  `"v":2` of a proxy of release 0.57 (the reason `bad-header`). Do not mix the versions: update the proxies (the agents
  on the hosts of the services, and `magrathea-k8s` in Kubernetes) and the backends (the Go package, the sidecar, the C
  library) together.
- A second TLV of the type `0xE1` comes after the TLV `0xE0`. Its value is a JSON object in UTF-8, at most 2048
  bytes:

```json
{"v":1,"signed":"<base64 of the signed bytes>","sig":"<base64>","statement":"<base64>"}
```

| Field | Content |
|-------|---------|
| `v` | The version of the value: `1`. |
| `signed` | The signed bytes (below), in base64 (standard, with padding). |
| `sig` | The Ed25519 signature of the proxy over `magrathea/v1/serviceid`, one byte `0x00`, and the signed bytes. |
| `statement` | The statement of the server node, in base64: the protobuf message `magrathea.sign.v1.Signed` with the body `magrathea.sign.v1.ServiceIdKey` (in `proto/magrathea/sign/v1/sign.proto`), signed by the node key with the purpose `serviceid-key`. |

The signed bytes are one JSON object. The reader verifies the signature over these exact bytes, and parses them only
after that:

```json
{"time":1767225600,"src":"10.244.1.7:40000","dst":"10.244.2.9:8080",
 "value":"<base64>","addresses":"<base64>","statement":"<base64>"}
```

| Field | Content |
|-------|---------|
| `time` | The time of the connection, in Unix seconds. |
| `src` | The source address and port of the TCP connection from the proxy to the backend. |
| `dst` | The destination address and port of that connection. In Kubernetes, the reader does not check it: the backend sees its own address, not the address of the Kubernetes Service. A policy can have the permitted destinations (below). |
| `value` | The SHA-256 of the value of the TLV `0xE0`, in base64. |
| `addresses` | The SHA-256 of the address block of the header (the overlay addresses of the caller), in base64. |
| `statement` | The SHA-256 of the statement (the bytes after the base64 decoding), in base64. |

The statement has these fields: the network ID, the ID of the server node that signed it, `service`, the Ed25519
signing key of the proxy, its Nebula key, and the start and the end of the certificate of the proxy.

The field `service` has the place of the proxy in it, in the statement and in the TLV `0xE0` (on each transport):

| The service | The field `service` |
|-------------|---------------------|
| a service of a device | `<service>.<device>`, for example `gitlab.web1` or `preview.laptop.alice`, also on a unix socket |
| a Kubernetes Service | `<service>.<namespace>.<cluster>` |

Two hosts can have a service with the same name. The device in the field prevents that one host signs for the backend
of the other host.

### The policy of the reader

The reader of the signed header needs these settings:

- The **network fingerprint** (64 hex digits): the pin. It is the field `network` of the TLV `0xE0`.
- The **service**: the field `service` of the statement and of the TLV `0xE0`.
- The **chain**: the signed manifests of the network from the version 1. The chain file is the protobuf message
  `magrathea.sign.v1.ManifestChain` in base64; blanks and line ends are permitted. The reader verifies the chain from
  the pin. A person who can change the chain file can only cause a refusal, or give an older chain.
- The **permitted source prefixes** (optional): the addresses of a NAT between the proxy and the backend.
- The **destinations** (optional; necessary for a proxy on the same host): the addresses that the proxy connects to,
  for example `127.0.0.1:8080`.
- The **start** (optional; necessary for a proxy on the same host): the time after the backend opened its port.

A backend on the same host as the proxy needs the destinations and the start. All processes of a host have the same
source address. Without the start, a local process that had the port before the backend can send a header that it got.
Without the destinations, the backend of another port of the service can do this. Thus the reader refuses a header
with a loopback address in `src` when the policy has no destination or no start.

The diagram shows the chain of trust from the pin to the header:

```mermaid
flowchart TD
    F["Network fingerprint: the pin<br/>(in the policy of the reader)"]
    M["Chain of the signed manifests<br/>check (when the reader loads the chain):<br/>the first manifest has the pin, each next one follows it"]
    N["Server nodes of the newest manifest<br/>(their node keys)"]
    S["Statement of a server node<br/>check: a node of the newest manifest signed it<br/>it has the signing key of the proxy and a lifetime"]
    K["Signing key of the proxy"]
    H["Signed header of a connection<br/>check: the signature with that key, the hashes,<br/>the network, the service, the time, the source"]
    F --> M --> N --> S --> K --> H
```

### The checks of the reader

The reader does all these checks before it uses a field of the TLV `0xE0`. Each failure closes the connection, and has
a reason code:

| Reason code | The check |
|-------------|-----------|
| `bad-header` | The header obeys the rules of a reader (above). The values of `0xE1` and of the signed bytes are JSON objects with only the fields of this page. |
| `no-signature` | The header has a TLV `0xE1`. |
| `bad-chain` | The chain leads to the pin. A server node of the newest manifest of the chain signed the statement, and the statement names that node. The statement has a signing key. |
| `wrong-network` | The statement is for the network of the chain. The field `network` of the TLV `0xE0` is the pin. |
| `bad-signature` | The signature is valid for the key of the statement. The three hashes agree with the header. |
| `statement-expired` | `time` is in the lifetime of the statement (the certificate of the proxy). |
| `wrong-service` | The field `service` of the statement and of the TLV `0xE0` is the service of the policy. |
| `clock` | `time` is not more than 30 seconds before or after the clock of the backend. Check the NTP of the node. |
| `src-mismatch` | `src` (the address and the port) is the remote address of the TCP connection, or the remote address is in a permitted source prefix. The reader compares parsed addresses: an IPv4-mapped IPv6 address is the IPv4 address. |
| `wrong-destination` | `dst` is one of the destinations of the policy, when the policy has destinations. It must have them when `src` is a loopback address. |
| `before-start` | `time` is after the second of the start of the policy, when the policy has a start. The client connects again. It must have a start when `src` is a loopback address. |
| `replay` | Through a permitted source prefix, or when `src` is a loopback address, the same signed bytes did not come before. The reader keeps them until the check of the time refuses them (at most 61 seconds). |
| `old-reader` | The reader knows the version of the TLV `0xE1`, of the TLV `0xE0` and of the statement. Update the reader. |

- The remote address is the address of the TCP connection as the backend sees it, not the address in the header.
- Without a permitted source prefix, a NAT between the proxy and the backend causes `src-mismatch`. With a prefix,
  the reader does not check the source port, and it keeps a replay cache. There is no setting that turns the check of
  the source off.
- The replay cache is in one reader. With a prefix, a header is valid for 30 seconds at each other reader of the
  same service (for example another replica of the backend) from each address of the prefix. Thus a compromised
  replica, or a process that reads a header on the path, can use the header of a caller once at each other replica.
  The reader can not bind the header to one backend behind a NAT. Keep the prefixes as small as the addresses of the
  NAT, and use the sidecar in the pod of the backend when you can: the sidecar has no prefix.
- An error never has a field of the value of `0xE0`.

### A backend on the host of the proxy

This section is for a backend of a [service of a device](services.md#a-backend-on-a-tcp-port) with the form `signed:`.
`magrathea services identity <service>` prints the values for the policy (`-json` for a program):

```text
network      3f9a…
service      wiki.web1
chain        /var/lib/magrathea-identity/chain
destination  127.0.0.1:8080 (port 443 of the service; identity: ready)
start        the backend sets it: the time after it opened its port
```

Obey these rules:

- **Set the destinations and the start.** Without them, the verifier refuses each header (refer to
  [The policy of the reader](#the-policy-of-the-reader)). Set the start to the time after the backend opened its port.
- **Only one process verifies.** The replay cache is in one process. With two processes that verify (for example
  two workers), a local process can send a copied header one time to the other process.
- **Copy the network and the service into the configuration of the backend.** Do not read the pin from the host at each
  start.
- **Load the chain file again**, for example each 10 seconds, and give it to the verifier (`SetChain`). The agent
  replaces the file after each new manifest. A verifier with the old chain accepts a server node that an admin
  removed, and refuses a statement of a new one (`bad-chain`).
- After `magrathea admin node rotate-keys`, or the removal of the server node that signed the statement, the verifier
  refuses the connections (`bad-chain`) until the host has a new statement. The agent asks for it at once. When many
  services of the host need one, or no server node gives one, the agent waits between the requests.

#### A container

- Mount the folder `/var/lib/magrathea-identity`, read-only. Do not mount the file `chain`: the container would keep
  the old file after the agent replaces it.
- With the network of the host (`--network=host`), no more settings are necessary: the backend sees the address of
  the proxy.
- With a published port, the backend sees another source address, and the verifier refuses the connection with
  `src-mismatch`. The address depends on the container engine and on its network mode. Find it, and permit only it:
  1. Give the container network a fixed subnet, so that the address does not change.
  2. Publish the port only on the loopback address: `-p 127.0.0.1:8080:8080`.
  3. Connect one time to the service. The error of the verifier has the remote address.
  4. Set this address as the permitted source prefix (`/32`, or `/128` for IPv6).
- The destination stays the address on the host (`127.0.0.1:8080`), not the address in the container: the proxy signs
  the address that it connects to.
- **A published port is weaker.** The permitted address is the same for each process of the host. A process that holds
  the port on the host can send a header that it just got to the container, and then its own data. Use a mounted unix
  socket when the user IDs of the container permit it, or the network of the host.

### Go

`signed.Listen` gives a TCP listener the `Accept` of `serviceid.Listen`: the first read of a connection verifies the
header, and `serviceid.From` gives the identity, as on a unix socket. A backend on the host of the proxy (a service of
a device):

```go
tl, err := net.Listen("tcp", "127.0.0.1:8080")
if err != nil {
	log.Fatal(err)
}
l, v, err := signed.Listen(tl, signed.Policy{
	Network: "3f9a…", // the network fingerprint
	Service: "wiki.web1",
	Chain:   chain, // the content of the chain file
})
if err != nil {
	log.Fatal(err)
}
// The server as in the example of a unix socket: srv.Serve(l); v.SetChain takes a new chain file.
```

- `signed.Listen` sets the start to the time of the call: call it after `net.Listen`. On a loopback address it sets
  the address of the listener as the destination; when the proxy connects to another address (for example a
  published port of a container), set `Destinations`.
- A header that is not valid closes the connection. `signed.ReasonOf` of the error of `serviceid.From` gives the
  reason code.

A backend in Kubernetes needs only the network, the service (`web.shop.prod`) and the chain. A server that does not
use a `net.Listener` reads the header itself with a `Verifier` (`signed.New`), for each connection:

```go
// c is a *net.TCPConn: read the header with a time limit, before the first byte of the application.
_ = c.SetReadDeadline(time.Now().Add(serviceid.HeaderTimeout))
id, err := v.ReadHeader(c, c.RemoteAddr().(*net.TCPAddr).AddrPort())
if err != nil {
	log.Printf("refused: %s", signed.ReasonOf(err)) // also err: the addresses, the skew
	c.Close()
	return
}
_ = c.SetReadDeadline(time.Time{})
```

- `signed.New` refuses a policy without a valid pin, service or chain. `SetChain` takes a new chain file.
- A `Verifier` is safe for many connections at once. The replay cache is its only state.
- The package `signedtest` has a test network with public keys, a valid header and a header for each reason code. A
  `Verifier` accepts the test network only with the setting `TestAnchor`. Do not use the test network for a real
  backend.

### The sidecar

A backend that can not verify the signature can use the sidecar `magrathea-serviceid` in its pod. The sidecar
verifies the signed header, and gives the header of the version 1 to the backend on a unix socket. The backend then
checks the sender as on a host. The flags, the counters and a Deployment are in
[Kubernetes Services](kubernetes.md#the-sidecar).

The sidecar can also run on the host of the proxy, for a backend with the form `signed:` that forks workers. Then
`-listen` must be the loopback address of the backend of the port (for example `127.0.0.1:8080`): only then the sidecar
also checks the destination and its own start. In a container, use the network of the host: the sidecar has no setting
for a published port. This use on a host has only unit tests. When the backend can listen on a unix socket for the
sidecar, it can usually also use the form `unix:` without the sidecar.

`magrathea-serviceid testheader` writes the headers of the test network into files, and `magrathea-serviceid probe`
shows whether a backend refuses false headers.

## Another proxy in front of the backend

Sometimes another proxy is between the proxy of the service and the backend, for example Envoy, HAProxy or nginx for
TLS, for a load balancer, or for routes by host name. The identity goes through such a proxy only when it forwards the
bytes and does not read them. The diagram shows the three kinds of a proxy in front of a backend, and what the backend
gets:

```mermaid
flowchart TD
    P["Proxy of the service<br/>writes the signed header"]
    L4["Proxy that only forwards the bytes<br/>for example Envoy tcp_proxy, HAProxy mode tcp<br/>no TLS, no PROXY protocol on its listener"]
    RW["Proxy that reads the PROXY header and writes a new one<br/>for example Envoy with the listener filter proxy_protocol"]
    L7["HTTP proxy or gateway<br/>for example an Envoy route, Envoy Gateway"]
    B1["Backend with a verifier<br/>the policy permits the address of the other proxy<br/>the identity of the caller, each header once"]
    B2["Backend with a verifier<br/>refuses the header when a byte of the address block<br/>or of the TLVs changed; not tested"]
    B3["Backend<br/>no identity: the requests of many callers<br/>use the same connections of the gateway"]
    P --> L4 --> B1
    P --> RW --> B2
    P --> L7 --> B3
```

- **On a unix socket, no other proxy can be in between.** The backend checks that the sender is the user
  `magrathea-services` ([The check of the sender](#the-check-of-the-sender)); a header from another proxy is false.
- **A proxy that only forwards the bytes** gives the signed header to the backend without a change. The backend sees
  the address of that proxy as the remote address, not the signed source: set the address of that proxy as a
  permitted source prefix of the policy (refer to [The policy of the reader](#the-policy-of-the-reader)). The reader
  then accepts each header one time. The other proxy must not do the TLS on that listener and must not expect the
  PROXY protocol: the signed header comes before the first byte of the client. The TLS can go through it to the
  backend. The sidecar `magrathea-serviceid` has no setting for a permitted source prefix: use the Go package or the C
  library.
- **A proxy that writes the PROXY header again** must copy the address block and both TLVs (`0xE0`, `0xE1`) byte for
  byte, because the signature covers them. Else the reader refuses the header (`bad-signature` or `bad-header`). This
  is not tested. Use a proxy that only forwards the bytes.
- **An HTTP proxy** (also a gateway) ends the TCP connection of the caller, and sends the requests of many callers
  through its own connections to the backend. The header of one connection does not tell the caller of a request.
  The identity ends at that proxy. Do not give the identity to the backend in an HTTP header that such a proxy
  writes: nothing in Magrathea verifies it.

The diagram shows one connection through a proxy that only forwards the bytes, on the host of the backend. The
backend of the service is the listener of the other proxy, for example
`sudo magrathea services backend wiki 443=signed:127.0.0.1:8443`:

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy of the service
    participant E as Other proxy (127.0.0.1:8443, forwards the bytes)
    participant B as Backend (127.0.0.1:8080, verifier)
    C->>P: Nebula tunnel and TCP connection
    P->>E: TCP connection to 127.0.0.1:8443
    P->>E: Signed header (dst 127.0.0.1:8443)
    E->>B: TCP connection from its own port
    E->>B: The same bytes: the signed header without a change
    Note over B: The checks of the signed header<br/>dst: 127.0.0.1:8443 is a destination of the policy<br/>src: not the remote address, but the remote address is in a permitted prefix<br/>The header was not used before
    C->>B: Data, through both proxies
```

The policy of this backend:

| Setting | Value |
|---------|-------|
| Destinations | the listener of the other proxy (`127.0.0.1:8443`): the proxy of the service signs the address that it connects to |
| Permitted source prefixes | the address of the other proxy as the backend sees it (`127.0.0.1/32`) |
| Start | the time after the backend opened its port |

**This is weaker than a backend that gets the connection directly.** With `127.0.0.1/32` as a permitted prefix, the
remote address does not separate the processes of the host. When the other proxy does not run, another local process
can take its port. It then gets the signed headers of the callers, and it can give each header one time to the
backend, followed by its own data. The start of the policy does not stop this: it is the start of the backend, not of
the other proxy. Use this only when the other proxy runs as a service that starts before the proxies of Magrathea, and
watch its port. In a container, the address of the other proxy is the address that the backend sees (refer to
[A container](#a-container)).

## The names of the features and the capabilities

The identity of the caller has three features of the gate (all server nodes must know them) and four capabilities (a
host or a proxy reports them). The names are similar, but each name has one function:

| Name | Type | Function |
|------|------|----------|
| `services/identity` | a feature of the gate | The option `identity` of a service and of an offer, and the table of the callers. |
| `services/identity-signed` | a feature of the gate | The signed header for a backend of a device service on a TCP port (`signed:`). |
| `k8s/identity` | a feature of the gate | The identity of the caller for a Kubernetes Service. |
| `device/service-proxy` | a capability of a host | The agent runs the proxies of the services of its host. |
| `device/service-identity` | a capability of a host | The identity for a backend on a unix socket. |
| `device/service-identity-tcp` | a capability of a host | The signed header for a backend on a TCP port of the host. |
| `device/service-identity-signed` | a capability of the proxy of a Kubernetes publication | The signed header for a Kubernetes Service. It is not the capability of a host for `signed:`. |

## Limits

- The identity is as strong as the host. Root on the host can write each identity to the backends of the host. On a
  device of a user, the user (root) can write a false identity only to the own backends.
- The signature of the signed header proves the header, not the data after it. A process on the path between the
  proxy and the backend can change the data after the header. TLS from the client to the backend with only a server
  certificate does not stop this for the identity: the process can send the header of a caller and then its own TLS
  session. Only a client authentication (a client certificate, a login of the application) binds the data to the
  caller. In Kubernetes, refer to [The pod network](kubernetes.md#the-pod-network).
- Nobody checks the owner of a TCP port on a host. When the backend does not run, another local process can take the
  port and get the connections and the identities of the callers. It can not write a valid header.
- There is no revocation of a statement before its end (the end of the certificate of the proxy). A person who was
  root on the host and copied the signing key can sign for the backends of this service on the host until then.
- The header on a unix socket has no signature. The backend trusts its host and the check of the sender.
- A source behind a subnet gateway or a WireGuard bridge, or on a routed address, is not a caller with an identity.
- The proxy closes an open connection when the identity of its caller changes (for example, a group is removed). The
  close comes with the next configuration of the host: when no server node is available, it comes later.
- The backend learns the device names and logins of its callers.

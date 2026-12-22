# The identity of the caller: the format for a backend

The proxy of a [service of a device](services.md) sends each connection from the overlay to a local backend. When the
backend is on a unix socket, the proxy also gives the identity of the caller: the device or the server node, the
login of the user of the device, and the groups of the caller that the audience of the service names. A backend can
then make a decision by user or by group, and write the user into its log, without a login of its own.

This page is the format for the authors of a backend. The Go package `github.com/scm2342/magrathea/pkg/serviceid`
reads and checks it. For other languages, use the rules of this page.

The API and the format have the version 0: there is no promise of compatibility before Magrathea 1.0.

## When the backend gets the identity

- Only a backend on a unix socket gets the identity. A backend on a loopback TCP port gets no identity: each local
  process can connect to a loopback port and write a false header.
- A backend on a unix socket gets the header at the start of **each** connection, also when the proxy can not confirm
  the caller. Then the kind is `unknown`. A connection without the header is never a connection of the proxy.
- The supervisor of the proxies (the user `magrathea-services`) connects to the socket. The proxy of the service
  itself can not open a unix socket: a seccomp filter refuses `AF_UNIX` sockets and io_uring.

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
{"v":1,"network":"<fingerprint>","service":"gitlab","kind":"device",
 "device":"laptop","login":"anna","groups":["dev","ops"]}
```

| Field | Content |
|-------|---------|
| `v` | The version of the value: `1`. |
| `network` | The fingerprint of the network. |
| `service` | The name of the service. |
| `kind` | `device`, `node` or `unknown`. |
| `device` | The device name of the caller. Only for the kind `device`. |
| `node` | The name of the server node. Only for the kind `node`. The certificate of a server node has its ID, not its name: the name comes from the table of the network. |
| `login` | The login of the user of the device. Only for the kind `device`; not there for a device of a profile. |
| `groups` | The groups of the caller that a rule of the policy for this service names. Not there when there is none. |

- `unknown` has only `v`, `network`, `service` and `kind`. The proxy could not confirm the caller: for example, the
  certificate of the tunnel does not agree with the table of the network, or the service does not have the option
  `identity`. Do not read `unknown` as a user with fewer rights. Read it as "no user".
- The proxy never cuts the list of the groups. When the value is too long, the kind is `unknown`.
- The groups are the groups of the audience of the service only. The value never has all groups of the caller.

## The rules of a reader

A reader must refuse the connection (close it, and send no byte to the application) when one of these is true:

- The signature is wrong, or the version is not 2.
- The command is not PROXY (for example LOCAL).
- The family is not `0x11`, `0x21` or `0x00`, or the address block is shorter than its family needs.
- The length is over 9435 bytes (the addresses of the family unix, one TLV of the identity, and 1024 bytes for other
  TLVs).
- A TLV is longer than the rest of the header.
- There is no TLV `0xE0`, or there are two.
- The value is longer than 8192 bytes, is not UTF-8, or is not one JSON object.
- The object has a field that this page does not name, or `v` is not `1`.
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

## Go

```go
uid := 993 // id -u magrathea-services
l, err := serviceid.Listen("/run/myapp/magrathea.sock", uid)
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

## Limits

- The identity is as strong as the host. Root on the host can write each identity to the backends of the host. On a
  device of a user, the user (root) can write a false identity only to the own backends.
- The header has no signature. The backend trusts its host and the check of the sender.
- A source behind a subnet gateway or a WireGuard bridge, or on a routed address, is not a caller with an identity.
- The proxy closes an open connection when the identity of its caller changes (for example, a group is removed). The
  close comes with the next configuration of the host: when no server node is available, it comes later.
- The backend learns the device names and logins of its callers.

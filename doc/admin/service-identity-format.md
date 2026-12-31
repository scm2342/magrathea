# The format of the identity of the caller

This page gives the byte format of the identity of the caller and the rules of a reader. You need it only when you
write your own reader. To read the identity in a backend, use the Go package or the C library: refer to
[The identity of the caller for a backend](service-identity.md).

The API and the format have the version 0: there is no promise of compatibility before Magrathea 1.0.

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
| `service` | The name of the service with its place, the same on each transport: `<service>.<device>` for a service of a device, `<service>.<namespace>.<cluster>` for a Kubernetes Service (refer to [The policy of the reader](service-identity.md#the-policy-of-the-reader)). |
| `kind` | `device`, `node` or `unknown`. |
| `device` | The device name of the caller. Only for the kind `device`. |
| `node` | The name of the server node. Only for the kind `node`. The certificate of a server node has its ID, not its name: the name comes from the table of the network. |
| `login` | The login of the user of the device. Only for the kind `device`; not there for a device of a profile. |
| `groups` | The groups of the caller that a rule of the policy for this service names. Not there when there is none. |

- `unknown` has only `v`, `network`, `service` and `kind`. Read it as "no user", not as a user with fewer rights.
  The causes are in [The identity](service-identity.md#the-identity).
- The proxy never cuts the list of the groups. When the value is too long, the kind is `unknown`.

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
- There is a TLV `0xE1`: the header is a signed header, and only a reader of the signed header takes it (below). A
  backend on a unix socket does not take a header that needs a proof.
- `kind` is not `device`, `node` or `unknown`.
- `network` or `service` is empty.
- A `device` has no `device` field, or has a `node` field.
- A `node` has no `node` field, or has a `device` or a `login` field.
- An `unknown` has a `device`, `node`, `login` or `groups` field.
- A string has a control character, a group is empty, or a group is in the list two times.

A reader skips the TLVs of other types. It reads the header with a time limit (the Go package: 10 seconds), and it
reads no byte after the header for the header.

## The signed header

The signed header is for a backend on a TCP port
([The signed header on a TCP port](service-identity.md#the-signed-header-on-a-tcp-port)). It is the header above with
one change: a second TLV of the type `0xE1` comes after the TLV `0xE0`. The value of the TLV `0xE0` is the same, with
`"v":1`.

The value of the TLV `0xE1` is a JSON object in UTF-8, at most 2048 bytes:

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
| `dst` | The destination address and port of that connection. In Kubernetes, the reader does not check it: the backend sees its own address, not the address of the Kubernetes Service. A policy can have the permitted destinations. |
| `value` | The SHA-256 of the value of the TLV `0xE0`, in base64. |
| `addresses` | The SHA-256 of the address block of the header (the overlay addresses of the caller), in base64. |
| `statement` | The SHA-256 of the statement (the bytes after the base64 decoding), in base64. |

The statement has these fields: the network ID, the ID of the server node that signed it, `service`, the Ed25519
signing key of the proxy, its Nebula key, and the start and the end of the certificate of the proxy.

The chain file is the protobuf message `magrathea.sign.v1.ManifestChain` in base64; blanks and line ends are permitted.

A reader of the signed header does all the checks of
[The checks of the reader](service-identity.md#the-checks-of-the-reader) before it uses a field of the TLV `0xE0`. The
values of `0xE1` and of the signed bytes are JSON objects with only the fields of this page; else the reason is
`bad-header`.

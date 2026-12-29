# Spike: dark-service

- Date: 2026-12-28
- Nebula version: 1.12.0, upstream (without the patches of `third_party/patches/nebula`)
- Test: `spikes/darkservice` (go test; a separate Go module). Not in `check`. Plan 73 §9 step a.

## Question

Can a C program without root contain a user-space Nebula that only listens (a "dark service", plan 73)? In detail:

1. Does the library operate through `-buildmode=c-shared` in a process with no root and no capabilities?
2. Is the instance silent for a sender without a valid certificate (with `listen.send_recv_error: never`)?
3. What is the size of the library?
4. Does upstream Nebula stop a flow after the removal of its inbound rule, when the instance has no outbound rules?
5. Does the socket pair (the interface of question 629) make the data slower?

## Method

The module `spikes/darkservice` has three parts:

- `embed`: upstream Nebula with `overlay.NewUserDeviceFromConfig` and `service.New` (no TUN); `Listen(port)`;
  `Accept()` gives the application end of a `socketpair(AF_UNIX, SOCK_STREAM)` and the identity of the caller as JSON
  (the address, the name and the groups of the certificate of the tunnel, from `Control.GetCertByVpnIp`). A goroutine
  copies between the other end and the overlay connection.
- `lib`: the C API (`embed_start`, `embed_listen`, `embed_accept`, `embed_free`) through cgo.
- `cdemo/demo.c`: a C echo service. It prints its UID and its effective capabilities (`capget`), then answers each
  caller with the identity JSON and the first message.

`embed/spike_test.go` makes a CA and the certificates for each test (`cert_test`), and runs all hosts in one process
on 127.0.0.1:

- `TestSilence`: for `send_recv_error` `always` and `never`, it sends packets to the UDP port of the instance and
  records each answer: random bytes, a header of each message type with an unknown index, a handshake header with
  random bytes, and a real handshake of a host of another CA. The handshake goes through a UDP forwarder that counts
  the bytes back from the instance. The control: a handshake of a host of the same CA.
- `TestFlowStop`: a caller connects to port 7000; data goes in both directions. Then a reload removes the inbound rule
  of the callers. The instance sends first, then the caller. Two cases: no outbound rules, and outbound `any`.
- `TestThroughput`: 64 MiB from a caller, read by the direct overlay connection (`net.Conn` of gVisor) and by the
  socket pair.
- `TestCProgram` (with `SPIKE_C=1`, `CGO_ENABLED=1` and a C compiler): builds `libdark.so` (with and without
  `-ldflags=-s -w`) and the C program, starts the program as the instance, and connects from a Go caller.

The command (from the root of the repository; the devshell has no `gcc`, thus `CC=cc` from the system):

```
nix develop -c sh -c 'cd spikes/darkservice && go test -v -count=1 ./embed'
nix develop -c sh -c 'cd spikes/darkservice && SPIKE_C=1 CGO_ENABLED=1 CC=cc go test -v -count=1 -run TestCProgram ./embed'
```

## Result

All questions have a positive answer.

1. **Without root.** The C program runs as UID 1000 with `CapEff 0000000000000000`. It answers the caller:
   `hello {"addr":"10.9.3.2","name":"caller-b","groups":["callers","dev"]}: ping`. The identity comes from the
   certificate of the tunnel; the application gets it before the first byte.
2. **Silence.** The bytes of the answers:

   | Packet | `always` (the default) | `never` |
   |--------|------------------------|---------|
   | random bytes | 0 | 0 |
   | message types 1, 3, 4, 5, 6 with an unknown index | 16 each (a RecvError) | 0 |
   | message type 2 (RecvError) with an unknown index | 0 | 0 |
   | a handshake header with random bytes | 0 | 0 |
   | a real handshake, a host of another CA | 0 | 0 |
   | a real handshake, a host of the same CA (the control) | 346 | 346 |

   With the default `always`, a scan finds the instance: a header with an unknown index gets a RecvError. With
   `never`, the instance answers only a valid certificate of its CA. The setting is necessary (plan 73 §5).
3. **Size** (linux/amd64): `libdark.so` 26.1 MiB, with `-s -w` 19.0 MiB. Most of it is Nebula and gVisor.
4. **The stop of a flow.** After the removal of the rule:

   | Outbound rules of the instance | instance to caller | caller to instance |
   |--------------------------------|--------------------|--------------------|
   | none | stops | stops |
   | `any` | continues | continues |

   Without outbound rules, upstream Nebula stops the flow in both directions: patch 0001 is not necessary. With
   outbound `any`, the packet of the instance makes a new conntrack entry, and the flow continues (the flaw of patch
   0001).
5. **Throughput.** Overlay connection 45 MiB/s, socket pair 46 MiB/s (64 MiB, one TCP connection, both hosts in user
   space in one process on one machine). The socket pair adds no measurable cost. The limit is the user-space stack.

## Decision

- Plan 73 can continue with step b (the ADR, the design review, plan 39). The defaults of plan 73 §5 stay: no outbound
  rules, `send_recv_error: never`.
- The library and its example need a C compiler in their Nix derivation (as `libmagrathea-serviceid`, step e).
- The docs of step g say: the throughput of an instance is that of a user-space stack (in the spike approximately
  45 MiB/s for one connection), less than a device with a TUN.
- The code stayed in `spikes/darkservice` until step e. It went after release 0.58 was complete (the commit after
  `ad095f56`), as the code of the other spikes (question 456): it is in the git history.

## Effect on ADRs and ideas

- IDEA-0057 (variant E): the spike shows that the library is feasible without root. Plan 73 is the work.
- ADR-0040 (the patches of Nebula): no change. The library uses the patched Nebula of the repository, but it does not
  need patch 0001 for its defaults.

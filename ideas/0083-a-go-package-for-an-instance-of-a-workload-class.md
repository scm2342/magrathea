# IDEA-0083: A Go package for an instance of a workload class

- Status: New (a feature request for 0.60.0; no release yet: the owner, 2027-01-02)
- Date: 2027-01-02
- Related ADRs: ADR-0102 (makes it easier: the core `internal/embed` exists; decision 7 stays: only a listener),
  ADR-0040 (makes it more difficult: Go ignores a `replace` in a dependency, so the program gets Nebula without the
  patches), ADR-0104 (no change: the identity of the caller of an instance), ADR-0004 (no change: no cgo),
  ADR-0075 (a second module is not necessary: refer to "The module")

## Idea

A public package `pkg/embed`: a Go program becomes an instance of a workload class in its own process. It is the
listener part of the Go SDK of IDEA-0057. `Dial`, UDP and the cloud OIDC tokens stay there.

- `Start(Config)`, and for the instance `Listen(port)`, `Wait`, `Status`, `Leave` and `Stop`.
- `Listen` gives a `net.Listener`, so `http.Server`, gRPC and `tls.NewListener` can use it.
- `Caller(conn)` gives the `*serviceid.Identity` of the caller, also through a `*tls.Conn`.
- The package sets its version and its capabilities itself. No type of `internal/` is in a signature.

## Reason

- Go refuses the import of `internal/embed` from another module, and a Go program can not load `libmagrathea-embed`
  (two Go runtimes in one process). Thus the language of Magrathea is the one without a native way.
- `magrathea workload run` starts one process for each connection: no shared state, no connection pool.

## Notes

### The patches of Nebula (to decide first)

`internal/embed` builds with the upstream Nebula 1.12.0, and its unit tests pass (checked 2027-01-02 on be0ee4fa). So a
program that imports the package gets Nebula without the patches, and no error says it.

The effect on an instance. It has no outbound rules, and its only traffic is the connections of `Listen`:

| Patch | Without it | Replacement in our own code |
|-------|------------|-----------------------------|
| 0001, 0005 | No effect expected: no outbound rule starts a denied flow again. The spike of plan 73 showed the stop of a flow after the removal of its rule on the upstream release | None |
| 0002 | A field of a log line | None |
| 0003 | An idle connection stops after 12 minutes | `firewall.conntrack.tcp_timeout` of an instance longer than the 2 hours of the first keepalive probe, for example 3 hours |
| 0004 | **Security:** a running connection continues after the caller lost the group of the rule | The instance compares the certificate of the peer of each open connection every few seconds, and closes the connection when the peer lost a group |

The ways:

- **A (recommended): the replacements in `internal/embed`.** The package is then safe with the upstream Nebula. No
  published fork, and no `replace` line in the application. The C library and `workload run` get the same second
  protection. The costs: the close comes some seconds after the new certificate, not with the next packet; and the
  removal of a group that no rule needs also closes a connection (the caller connects again).
- **B: a published module with the patched source,** and a constant that stops the build without the `replace` line. It
  is close to a fork (a non-goal of plan 01), and each application needs the line.
- **C: wait for the upstream release** with #2132 and #2174. No known date; 0003 is not reported yet.

Way A needs a spike first: the three cases (a removed rule, a lost group, an idle connection) on the upstream Nebula.
When one of them fails, the decision is open again.

### The module

The main module. The import then uses the usual tag of a release. The application gets the minimum Go version and the
minimum versions of our dependencies, but compiles only the packages that it imports.

### Security

- No change of the trust model: for the server nodes it is an instance of the library (A12 of plan 39).
- The application must update the module itself. `Status` and the report to the server nodes show the version, so an
  admin finds old instances.
- The API is a new promise. Before 1.0 it can change, as `pkg/serviceid`.

### The size

Small to medium. The core, the enrollment, the limits, the server side and the documentation of the classes exist.

| Step | Content | Size |
|------|---------|------|
| a | The spike on the upstream Nebula; the decision about the patches; the ADR | Small, but it decides |
| b | The replacements of 0003 and 0004 in `internal/embed`, each with a test that fails first | Medium (security) |
| c | `pkg/embed`: the wrapper, `net.Listener`, `Caller`, `Status` | Small |
| d | A Go module outside of the repository in a Nix check: it compiles the example of the documentation with the upstream Nebula and without cgo | Small |
| e | The VM test: the identity; the lost group with and without the option `identity`; the removed rule | Medium |
| f | `doc/admin/workload-library.md`, plan 39, `CHANGELOG.md` | Small |

No change of the state machine, of the wire formats or of the server nodes is expected, so no feature gate.

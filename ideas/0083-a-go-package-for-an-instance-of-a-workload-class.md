# IDEA-0083: A Go package for an instance of a workload class

- Status: Promoted to plan 80 (release 0.61: the owner, 2027-01-02) and ADR-0107 (Proposed)
- Date: 2027-01-02
- Related ADRs: ADR-0107 (makes it possible: the patched Nebula is in the module), ADR-0102 (makes it easier: the core
  `internal/embed` exists; decision 7 stays: only a listener), ADR-0040 (makes it more difficult: Go ignores a `replace`
  in a dependency), ADR-0104 (no change: the identity of the caller of an instance), ADR-0004 (no change: no cgo),
  ADR-0075 (a second module is not necessary)

## Idea

A public package `pkg/embed`: a Go program becomes an instance of a workload class in its own process. It is the
listener part of the Go SDK of IDEA-0057. `Dial`, UDP and the cloud OIDC tokens stay there.

- `Start(Config)`, and for the instance `Listen(port)`, `Wait`, `Status`, `Leave` and `Stop`.
- `Listen` gives a `net.Listener`, so `http.Server`, gRPC and `tls.NewListener` can use it.
- `Caller(conn)` gives the `*serviceid.Identity` of the caller, also through a `*tls.Conn`.
- No type of Nebula or of `internal/` is in a signature.

## Reason

- Go refuses the import of `internal/embed` from another module, and a Go program can not load `libmagrathea-embed`
  (two Go runtimes in one process). Thus the language of Magrathea is the one without a native way.
- `magrathea workload run` starts one process for each connection: no shared state, no connection pool.

## Notes

### Nebula (the owner, 2027-01-02)

A program that imports the package must get Nebula with our patches: without patch 0004, a running connection
continues after the caller lost the group of the rule.

- **The way: a generated copy of the patched Nebula in our module** (`internal/nebula`), with its own import path. The
  application needs no extra line. When upstream has the patches, the copy goes away, and the API does not change.
- **Not selected:** our own code in place of the patches 0003 and 0004 (the first recommendation: security code without
  a use after the merge); a second public module; a `replace` line in each application; to wait for upstream.

The experiments, the design, the security, the steps and the way back are in plan 80.

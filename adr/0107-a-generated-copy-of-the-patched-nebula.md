# ADR-0107: A generated copy of the patched Nebula in the module, until upstream has the patches

- Status: Accepted (the owner, 2027-01-02, question 679)
- Date: 2027-01-02

## Context

ADR-0040 builds Nebula with our patches: the repository has only the patches, and a `replace` line in `go.mod` points
to the patched source. Go ignores the `replace` lines of a dependency. Thus a Go program that imports a public package
of Magrathea gets the upstream Nebula without the patches, and no error says it. Patch 0004 is a security fix for an
instance of a workload class: without it, a running connection continues after the caller lost its group.

The owner wants the public Go package (IDEA-0083, plan 80). The owner prefers upstream to a fork, permits our own
Nebula as long as we have patches, and wants to go back to upstream later (2027-01-02). Plan 01 has the non-goal
"It does not make a fork of Nebula".

Experiments of 2027-01-02 (plan 80 §2) showed:

- The full module builds with a copy of Nebula under another import path, without `replace`.
- A program with two copies of Nebula stops with a panic at its start, because both copies register the same protobuf
  names. With other names in our copy, the program starts.
- `govulncheck` finds no advisory of Nebula with the `replace` line of ADR-0040, and none with the copy.

## Decision

1. **A generated copy.** The module has a copy of the patched Nebula in `internal/nebula`, in git. A generator makes it
   from the pinned upstream release and the patches in `third_party/patches/nebula`. Nobody edits it by hand.
2. **The only changes of the generator:** the packages that we use, without the tests; the import paths; the names in
   the global protobuf registries; a file with the upstream version and the patches. The wire formats do not change.
3. **One Nebula for all binaries.** All code of the module imports the copy. The `replace` line and the link
   `third_party/nebula` go away. This replaces the third item of the decision of ADR-0040, and "not a copy of Nebula" in
   its first item. The other items of ADR-0040 stay: the patches are the source, each patch is small and has a test that
   fails without it, and we remove a patch when upstream has the fix.
4. **Not a fork.** The copy is a build product of the patches. It gets no function of its own. A change goes into a
   patch, and each patch goes to upstream or has a written reason (question 680: 0002, 0003 and 0005 wait). Plan 01 gets
   this exception to its non-goal.
5. **A check proves the copy:** it runs the generator again and compares each file.
6. **No Nebula type in a public package** (`pkg/`). Thus the way back to upstream changes no API.
7. **Advisories stay visible.** A check scans the same code with the upstream import path and version. The SBOMs name
   the upstream Nebula and its patches. For an advisory of Nebula that affects the copy, Magrathea publishes its own
   advisory (question 681).
8. **The end.** When a release of Nebula makes all patches unnecessary, the next minor release of Magrathea imports
   upstream again and deletes the copy (plan 80 §8). A check builds the module with the upstream path, so that this way
   stays open.

## Alternatives

- **Our own code in place of patches 0003 and 0004, with the upstream Nebula** (the first recommendation of IDEA-0083):
  new security code that closes a connection some seconds late, and that has no use after the merge of the patches.
  Rejected.
- **A second public module with the patched source:** a second repository or tag for each release, and it looks like a
  fork. The scanners miss it too. Rejected.
- **A `replace` line in each application:** the application gets Nebula without the patches when the line is missing.
  Rejected.
- **Wait for upstream:** there is no date, and three patches are not reported. Rejected.
- **The copy only for the public package:** the binary `magrathea` also uses `internal/embed`, so it would have two
  copies of Nebula. Rejected.

## Consequences

- A Go program gets the patched Nebula with a normal `go get`. A build without Nix needs no link and no download step.
- The copy can stay for a long time. The reports of three patches wait until the maintainers of Nebula answer on
  #2132 or #2174 (question 680), so its end has no date.
- The repository gets approximately 190 files and 42,000 lines of generated code (1.3 MB). A change of a patch also
  changes the copy in the same commit.
- A scanner of a user does not see Nebula in the module. Item 7 is the control, and the documentation says it. It needs
  work of the owner for each such advisory (question 681).
- A program that also imports the upstream Nebula has two copies. They share the metrics registry of the process.
- The supply chain (A10 of plan 39): a changed file in the copy is a new place for an attack. The control is the check
  of item 5, which starts from the release with its pinned hash.

## Related ideas

- IDEA-0083 (a Go package for an instance of a workload class): this ADR makes it possible (plan 80).
- IDEA-0057 (an SDK for applications): easier; a later `Dial` uses the same copy.
- IDEA-0045 and IDEA-0059 (they can need a patch of Nebula): no change; such a patch still needs a new decision, and it
  would delay the end of the copy.

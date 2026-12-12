## The change

<!-- What changes and why. Refer to the issue, the plan or the ADR. -->

## Checklist

- [ ] A bug fix has a test that fails without the fix.
- [ ] The documentation in `doc/` agrees with the change (ASD-STE100, lines of at most 120 characters).
- [ ] `gen-proto` after a change of `proto/`; `update-vendor-hash` after a change of `go.mod` or `go.sum`.
- [ ] The commits follow Conventional Commits and name the tests that ran (`Tested: …`).
- [ ] Each commit has the sign-off of the Developer Certificate of Origin (`git commit -s`).
- [ ] A change of a core concept (trust model, state machine, wire formats, cryptography) has a decision in `plans/`.

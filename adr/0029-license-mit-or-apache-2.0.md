# ADR-0029: License: MIT or Apache-2.0

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea imports Nebula. Nebula uses the MIT license. Magrathea needs a license before the first code.

## Decision

Magrathea uses the dual license "MIT OR Apache-2.0". Each user selects one of the two licenses.

## Consequences

- The license is compatible with Nebula and with most Go dependencies.
- Apache-2.0 gives a patent grant to users who want it. MIT gives a short license to users who want it.
- Companies can use Magrathea easily. Other parties can also make closed products or services from it.
- The repository needs `LICENSE-MIT` and `LICENSE-APACHE`. Each new dependency must have a compatible license.
  CI checks the licenses of the dependencies.
- This decision answers question 11 in `plans/06-open-questions.md`.

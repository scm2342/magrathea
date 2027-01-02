# The classification standard of a security round

This standard is fixed. Each rating in a round (by a reviewer and by the agent that verifies) quotes the rule that
gives it. A change of this standard is a decision of the owner (a question in plan 06), not of a round.

Magrathea's priorities (ADR-0002): security and resilience first, ease of use very close. The client is not trusted
(ADR-0014): each control must be on a host that the client does not control.

## 1. Attackers

Rate each finding against the weakest attacker that can do it. The list is closed; use the ID.

| ID | Attacker | Has |
|----|----------|-----|
| A1 | Internet, unauthenticated | network access to the public endpoints (the API of the nodes, the edge, Nebula UDP) |
| A2 | Underlay network attacker | can read, drop, change and replay packets between hosts (MITM on the underlay) |
| A3 | A malicious device of the network | a valid device key and certificate; full control of its own agent and Nebula |
| A4 | A user without a role | a valid account and session; the rights of the role "member" |
| A5 | A user with a role (insider) | owner, admin, approver, debugger or viewer; bound by the four-eyes and step-up rules |
| A6 | One compromised server node | its keys, its state replica, its process (ADR-0042: one node is contained) |
| A7 | A local attacker on a device | another OS user (A7a), or malware in the account of the user (A7b), or another app on the same phone with network access (A7c, release 0.35, plan 46); not root |
| A8 | The operator of the edge or of a proxy | sees what passes the edge (plan 32 §4.2) |
| A9 | An IdP, a SCIM client, or another system with a machine identity (a gatekeeper, a proposer) | sends tokens, claims, SCIM requests, verdicts or proposals within its configuration |
| A10 | The supply chain | a dependency, a build input, a release artifact, a pinned upstream |
| A11 | A compromised Kubernetes cluster (plan 39) | the operator and the proxies of one cluster: its enrollment, its proxy keys, its cluster objects and their scope |
| A12 | A compromised application of an instance of a workload class (plan 39, ADR-0102) | its key directory, its Nebula, its process, a token of its class |

Out of scope (not a finding, unless a document claims otherwise): root on a server node of the majority, root on a
device against that device, the owner of the offline root key, a majority of the voters.

## 2. Properties

Each finding has exactly one main property:

| ID | Property |
|----|----------|
| P-C | Confidentiality (keys, tokens, sessions, personal data, traffic, metadata) |
| P-I | Integrity (state, policy, certificates, configuration, audit) |
| P-A | Availability (of the network, a node, a device, a function) |
| P-AUTHN | Authentication (who) |
| P-AUTHZ | Authorization (what; roles, four-eyes, step-up, consent, entitlements) |
| P-ACC | Accountability (audit log, attribution, tamper evidence) |
| P-PRIV | Privacy (data minimization, what an operator or another user can learn) |
| P-RES | Resilience and recovery (outage budget, backup, restore, upgrade, rollback) |
| P-CRYPTO | Cryptography (algorithms, randomness, key handling, signatures, TLS, pins) |
| P-SUPPLY | Supply chain and build (dependencies, reproducibility, signatures, SBOM) |
| P-DOC | Documentation correctness (a statement of `doc/`, `README.md`, a usage text or an error message that is wrong or missing) |
| P-OPS | Operational safety (insecure defaults, foot-guns, unclear warnings, unsafe procedures) |

## 3. Severity

Select the level with the first row (from the top) that matches. Rate the worst realistic impact for the weakest
attacker of §1, with the configuration of the documentation (the defaults), not with a misconfiguration (that is
P-OPS).

| Level | Rule |
|-------|------|
| **critical** | A1, A2 or A3 breaks a core guarantee without unusual preconditions: issue or accept a certificate that the policy does not permit; change the policy, the manifest or the state; read or use a CA, node, signer or device key; take over an account; or stop the whole network (all nodes or all devices) persistently. Also: silent corruption or loss of the state of the cluster. |
| **high** | A4, A6, A7b, A8, A9, A11 or A12 gets a capability beyond its role or containment (ADR-0042 for A6; for A11 the scope of its cluster object; for A12 its class); a bypass of four-eyes, step-up, debug consent, the idle limit or the entitlements; disclosure of a secret (key, token, session, passphrase) or of the personal data of other users; one device or user can stop a function for all; a recovery or restore that silently fails. Also: **P-DOC** that tells an admin to configure a security function in an insecure way, or claims a protection that does not exist. |
| **medium** | Needs a precondition that the attacker does not control (a specific configuration, a user action, a race, A7a), or the impact is limited to one device, one node or one function; a gap in defense in depth of a documented control; a denial of service of one node or one feature that recovers; a missing audit record of a security event. Also: **P-DOC** that is wrong about a security-relevant default, limit or behavior. |
| **low** | Hardening; a leak of non-sensitive metadata; robustness at the edge of an input; a missing rate limit without a demonstrated effect. Also: **P-DOC** that is wrong about a function that is not security-relevant (a flag, an output, a link). |
| **info** | An observation, a recommendation or a maturity remark without a defect. |

Rules against drift:

1. Uncertainty about the **exploitability**: take the lower level and set the confidence to `plausible`.
   Uncertainty about the **impact**: take the higher level.
2. Do not raise a level for "could be combined with an unknown bug". A chain of two findings is its own finding,
   rated as the chain, and it names both.
3. The effort of the fix does not change the level.
4. A finding against an accepted risk (plan 30, an ADR with a documented trade-off) is not a new finding unless the
   code makes the risk larger than the record says; then rate the difference.
5. The same defect in several places is one finding with several locations.
6. A test that is missing is not a security finding by itself; it is a maturity remark (info), unless a security
   control has no test at all (low).

## 4. Confidence

| Value | Rule |
|-------|------|
| `confirmed` | The code (or a test) shows the failure scenario completely: file and line, the input, the wrong result. |
| `plausible` | The scenario is likely, but one step is not shown (for example the behavior of a dependency). |
| `speculative` | A suspicion. Reviewers may report it as info only; it does not get an `S-<n>`. |

## 5. Maturity

### 5.1 Dimensions

Rate each dimension 0 to 4 with evidence (files, counts, commands). Compare with the last round.

| Dimension | 0 | 2 | 4 |
|-----------|---|---|---|
| Tests | few unit tests | unit tests of most packages, some VM tests | each security control has a test through its entry point; VM tests of the network functions; negative tests |
| Fuzzing and property tests | none | fuzz targets for parsers | fuzz targets for each parser and the state machine, run regularly (`fuzz-long`) |
| Documentation accuracy | docs missing or often wrong | most statements correct | each statement checked (commands, flags, defaults, outputs); tests tie docs to code |
| Threat model coverage | none | ADRs per topic | a complete threat model; each attacker of §1 has documented controls and accepted risks |
| Operability | no monitoring | metrics and logs | alerts for each security event, runbooks, backup and restore tested |
| Release and supply chain | unsigned builds | signed releases | reproducible, signed, SBOM, pinned inputs, a vulnerability check before each release |
| Code health | large unstructured code | lint clean, clear packages | lint and static analysis clean, small reviewed changes, no dead code |
| Dependency hygiene | unpinned | pinned | pinned, reviewed, minimal, updated with a process |
| Incident response | none | a security contact | a contact, a process, revocation and rotation procedures that are tested |
| External review | none | AI reviews | an independent human review of the critical parts |

### 5.2 Verdict

Select one: `not for use`, `home lab`, `small trusted team`, `production with caveats`, `production`. A verdict higher
than the last round needs no open critical or high finding and a reason for each dimension that changed.

## 6. Release rules

The agent applies them in auto mode, and recommends them in normal mode.

| Severity | Release |
|----------|---------|
| critical | A patch release at once on the branch of each maintained version (the last minor; `release/README.md`), and on `main`. The fix may break compatibility (with a gate and a documented order of the update). |
| high | A patch release on the branch of the last minor, and on `main`. If the fix needs a change of the state or of a wire format that a patch release can not make, the next minor release, marked as a security release, as soon as possible. |
| medium | The next minor release on `main`. |
| low | The next minor release when the benefit is worth the cost of the fix (the size alone is no reason to wait). The backlog of plan 30 only for a fix that is not worth it now or that needs a decision of the owner first; write the reason. |
| info | No release. A remark in plan 30, or an idea in `ideas/` (ADR-0031). |
| P-DOC (each level) | Fixed in the round on `main`; also on the patch branch when the patch release changes that statement or the statement is wrong for that version. |

Bundling: all critical and high findings of a branch go into one patch release when they are ready together; a
critical finding does not wait for a high one. Several releases in one round are normal (for example a patch
release of the last minor and the next minor).

Long tests: from release 1.0.0 on, recommend `fuzz-long` and `vm-test chaos` to the owner before each release
(`release/README.md`, step 1). Before 1.0, do not recommend them. The agent does not run them.

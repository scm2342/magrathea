# IDEA-0067: Diagrams in the documentation (Mermaid)

- Status: Promoted to release 0.56 (question 610); done (plan 69 §7, step d)
- Date: 2026-12-26
- Related ADRs: ADR-0003 (ASD-STE100: the text stays the reference), ADR-0002 (security first: a diagram shows where
  each check is)

## Idea

A page of `doc/` that explains how two or more parts work together gets a diagram in Mermaid (a fenced code block; no
build step, no image file). A rule in `AGENTS.md` ("User documentation") makes this permanent:

- A page that explains how two or more parts work together starts with a diagram.
- A flow with three or more steps between parts has a sequence diagram. An object with states has a state diagram.
- A diagram shows where each check is. It has at most approximately 7 parts; else make two diagrams.
- The text near the diagram becomes shorter: do not say the same thing two times. Keep the limits, the defaults and the
  exceptions in the text.
- A security statement is always in the text too. The diagram is an aid, not the only source.
- A change of the behavior changes the diagram in the same commit.

## Reason

The documentation has too much text and almost no pictures. All of `doc/` has two diagrams: ASCII pictures in
`doc/concepts.md` and `doc/getting-started.md`. The longest pages have approximately 6,000 to 10,000 words of prose
(`frontends.md`, `kubernetes.md`, `installation.md`, `devices.md`, `server-nodes.md`).

The problem is largest where more than one part works together. On the pages about the services of a device, the
Kubernetes Services and the identity of the caller, the reader must find these answers in long lists:

- Which part connects to which part?
- What does each part verify, and in which order?
- Which key or certificate proves it?
- What occurs when a check fails?

This is also a security problem: an admin who does not understand where a check is can make a wrong configuration.

## Notes

### The format

Use Mermaid in a fenced code block. No build step and no image file are necessary.

| Host | Mermaid | PlantUML |
|------|---------|----------|
| GitHub | rendered, in Markdown files, issues and pull requests | not rendered |
| Forgejo | rendered, no setup | only when the operator of the host adds it |
| SourceHut | not rendered: the reader sees the source text | not rendered |

- PlantUML is not equal here: GitHub does not render it. `plans/diagrams/` has PlantUML sources with compiled SVG files.
  They can stay; new diagrams in `doc/` use Mermaid.
- SourceHut: no diagram language renders there, as far as its documentation shows. Its Markdown permits images, so only
  a compiled image would operate. The Mermaid source stays readable as text, and the text of the page has all facts.
- `magrathea docs` and the MCP server give the pages as text. They also show the Mermaid source. The two ASCII diagrams
  operate everywhere and can stay.

Rules for the source: use only `flowchart`, `sequenceDiagram` and `stateDiagram-v2`. Do not set colors (the dark mode of
the host selects them). Use no links and no icons. The version of Mermaid is different on each host.

### The places

**First: the pages of this request**

| Page and section | Diagram | It shows |
|------------------|---------|----------|
| `admin/services.md`, "How a service runs" | flowchart (draft A) | the client, the proxy, the supervisor, the two types of backend, the checks |
| `admin/services.md`, "A service that a server publishes" | sequence | the request signed with the device key, the check against the offer, the approval, the key, the certificate |
| `admin/service-identity.md`, start of the page | sequence (draft B) | the identity on a unix socket |
| `admin/kubernetes.md`, "The parts" | sequence (draft C) | from the cluster object to a proxy with a certificate |
| `admin/kubernetes.md`, "How a backend gets the identity" | sequence (draft D) | the signed header and the sidecar |
| `admin/service-identity.md`, "The policy of the reader" | flowchart | the chain of trust: fingerprint → manifests → server node → statement → signing key → header |

**Second: the trust and the control of the network**

| Page and section | Diagram | It shows |
|------------------|---------|----------|
| `concepts.md`, "Devices and enrollment" | state | the states of a device (pending, quarantined, active, revoked) and who changes them |
| `concepts.md`, "Certificates" | flowchart | the operational and the bootstrap certificate, and what each one can reach |
| `admin/server-nodes.md`, "Entitlements" | sequence | the voters sign, the server process asks, the signer checks and issues |
| `admin/server-nodes.md`, "Why more server nodes" | sequence | the configuration agreement: a device asks a second node |
| `admin/changes.md`, start of the page | state | draft, review, step-up, proposal, second approval, revision |
| `admin/edge.md`, "OIDC through the edge" | sequence | the browser, the IdP, the edge, the credential node, the device |
| `user/join.md`, "The guided way" | flowchart | which way to join: a token, the IdP or an access request |

**Third: other flows and paths**

| Page and section | Diagram | It shows |
|------------------|---------|----------|
| `admin/server-nodes.md`, "Relays" | flowchart | two devices, each behind its own NAT, and the relay (it also helps the report about this wording) |
| `admin/server-nodes.md`, "The rotation of the CA of a node" | sequence | the old CA, the new CA, the overlap, the signature of the offline root |
| `admin/routing.md`, "Subnet gateways" and "Exit nodes" | flowchart | the path of a packet, and where the policy applies |
| `admin/wireguard.md`, start of the page | flowchart | the peer, the bridge, the overlay, and where the traffic is decrypted |
| `admin/devices.md`, "The idle limit and the confirmation limit" | state | active, limit reached, only the bootstrap certificate, confirmed |
| `admin/dns.md`, "How it works on a device" | flowchart | which name goes to which resolver, in the split mode and in the mode `full` |
| `admin/debug.md`, start of the page | sequence | the consent of the user, the query, the checks of the server nodes and of the agent |
| `admin/https.md`, "The private CA" | flowchart | the offline root, the intermediate CA, the issuer, the certificates |
| `admin/backups.md`, "The leader and the second node" | sequence | the leader sends, a second node checks |

No diagram is necessary for references and lists of commands: `installation.md`, `frontends.md`, `monitoring.md`,
`runbooks.md`. `installation.md` and `frontends.md` are long for a different reason. Examine separately if they need
shorter text or more pages.

### Drafts

These drafts come from the documentation, not from a test. They render with Mermaid 12.4.1. Check each one against the
code before you use it.

**Draft A: a service of a device**

```mermaid
flowchart LR
    subgraph C["Client device"]
        CN["Nebula<br/>certificate of the client"]
    end
    subgraph H["Host (Linux device)"]
        subgraph U["Unit magrathea-services"]
            P["Proxy of the service<br/>Nebula in user space<br/>certificate of the service"]
            S["Supervisor"]
        end
        T["Backend on a TCP port<br/>127.0.0.1:8080"]
        X["Backend on a unix socket<br/>/run/wiki/magrathea.sock"]
    end
    CN ==>|"Nebula tunnel (encrypted)<br/>check 1: certificate<br/>check 2: policy"| P
    P -->|"TCP, no identity"| T
    P -.->|"asks for a connection"| S
    S -->|"check 3: owner of the socket<br/>then the proxy gets the connection"| X
    P -->|"header with the identity, then the data"| X
```

**Draft B: the identity on a unix socket**

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy of the service
    participant S as Supervisor
    participant B as Backend (unix socket)
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)
    Note over P: Find the caller in the table of the network<br/>Compare the row with the certificate
    alt the certificate confirms the row
        Note over P: kind = device or node, login, groups
    else no row, or a difference
        Note over P: kind = unknown
    end
    P->>S: Request a connection to the backend
    S->>B: Connect
    Note over S: Check: the listener has the recorded uid
    S-->>P: Give the connection
    P->>B: Header (TLV 0xE0, v 1)
    Note over B: Check: the peer has the uid of magrathea-services<br/>Check: the header obeys the rules<br/>Decide by user or group
    C->>B: Data, through the proxy
    B-->>C: Data, through the proxy
```

**Draft C: how a Kubernetes Service gets into the overlay**

```mermaid
sequenceDiagram
    participant A as Admin
    participant M as Server nodes (with the signers)
    participant O as Operator
    participant P as Proxy pod
    A->>M: Cluster object: public signing keys, scope, profile
    Note over M: The voters sign the cluster object
    O->>M: Log in with the ServiceAccount token
    Note over M: Check the token against the keys of the cluster object<br/>The signer checks it again
    O->>M: Publish a Service: names, ports, groups
    Note over M: Check the scope of the namespace<br/>Outside the scope: refuse, or wait for an admin<br/>The voters sign the publication
    O->>P: Make the proxy with its own ServiceAccount
    P->>M: Enroll: token and new keys
    Note over M: The signer checks the token against the cluster object<br/>and the publications that the voters signed
    M-->>P: Certificate, configuration
    Note over P: Verify the manifest from the network fingerprint<br/>Apply a configuration only when a second server node agrees
```

**Draft D: the identity of the caller in Kubernetes, with the sidecar**

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy pod
    box Pod of the backend
        participant S as Sidecar
        participant B as Backend
    end
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)<br/>Compare the certificate with the table of the callers
    P->>S: TCP through the Kubernetes Service<br/>signed header (0xE0 v 2, 0xE1)
    Note over S: Chain: from the pinned fingerprint to the newest manifest<br/>Statement: signed by a server node of that manifest<br/>Signature: made with the key of the statement<br/>Network, service, time and source address agree
    alt a check fails
        S--xP: Close the connection (reason code in the log)
    else all checks pass
        S->>B: Connect to the unix socket
        Note over S: Check: the listener has the uid of the backend
        S->>B: Header (0xE0 v 1)
        Note over B: Check: the peer has the uid of the sidecar<br/>Decide by user or group
        C->>B: Data, through the proxy and the sidecar
    end
```

### Acceptance

- The rule is in `AGENTS.md`.
- The diagrams of the first group are in `doc/`, and the text near them is shorter without a lost fact.
- Each diagram is checked on GitHub and on a Forgejo host, in the light and the dark mode, and on a phone.
- Optional: a check that parses each Mermaid block, so that a syntax error fails before the release. It makes no image.

The second and the third group can come later, one page at a time.

### Security and resilience

No effect on the trust model, the keys or the availability. One risk: a diagram that is wrong or too simple can give a
false idea of a check. Thus the review of a diagram compares it with the code, and the text stays the reference.

The hosts render the diagrams. Thus the binary, the web GUI and the build get no new dependency.

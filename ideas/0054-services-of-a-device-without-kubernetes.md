# IDEA-0054: Services of a device without Kubernetes (servers and devices of users)

- Status: Promoted to plan 61 / ADR-0093 (Proposed; release 0.51, question 514)
- Date: 2026-12-18
- Related ADRs: ADR-0093 (decides this idea), ADR-0090 (makes it easier: the second identity of a host and the
  offers are the pattern), ADR-0085 (makes it easier: the publication, the proxy in user space, the
  destination-only groups
  and `mg:service` are the base; its cluster object is the model of the scope), ADR-0091 (makes it easier: the
  function "is this name free" and the rule that no name of another owner is below a login), ADR-0014 (no change:
  the scope and the names are checked on the server nodes; the consent of the user is an addition, not the control),
  ADR-0009 (no change: the proxy has no network capability, as the proxy of ADR-0085), ADR-0052 (no change: the
  voters sign each publication), ADR-0020 (makes one part impossible without a new decision: MCP applies no change
  without a person), ADR-0077 (makes it easier: a grant of the user that the agent enforces)

## Idea

A device offers a **service** to the overlay, as a Kubernetes cluster does with plan 56, but without Kubernetes.
A service is a publication: its own device with the system group `mg:service`, its own overlay address, a name, ports
and destination-only groups. The agent of the host starts a proxy without privileges (Nebula in user space, as plan
56 §9). The proxy sends each port to a local backend, for example `127.0.0.1:8080`.

The idea has three levels. Each level is useful alone.

1. **A service on a server, defined by an admin.** The admin makes the service in Magrathea: the name, the ports, the
   groups, and the hosts (devices of a profile) that run it. No new principal: the host only runs what the admin
   assigned. More hosts give more devices and more addresses for the name (the replicas of plan 56 §9.4).
2. **A server publishes services itself, inside a scope.** A profile gets a scope, as the cluster object: the names,
   the groups, the maximum number, `publish: auto|approval`. A command on the host (`magrathea service publish`)
   makes a publication; the device key of the host signs the request. This is for the automation of a deployment.
3. **A device of a user publishes a service.** The admin gives a scope to users (by group). The user gives the
   consent on the device, one time for each service, or before as a **pre-approval** (the ports, the audience, the
   time). Inside the pre-approval, the CLI makes a service without a new question to the user.

The backend address is only in the local configuration of the host, never in the replicated state (as the PROXY
setting of plan 59 §5). Thus no admin and no server node can make a device open a local port.

## Reason

- Today, a server in the overlay is only a device. The policy names the host (`to device:web1 tcp/443`), and the name
  is the name of the host. A service has no own name, address or group, and it can not move to another host.
- A service device is destination-only and is not a member of `any` as a source (plan 56 §11.1). A person with
  the key of the service can answer for it and can reach no other host. A rule to the host device opens the
  network stack of the host; a rule to the service opens only the ports that the proxy sends.
- The backend can listen only on the loopback address. It is then not reachable from the local network of the host.
- For users: to show a local development server, a preview or a tool to colleagues, without a tunnel service of the
  internet. The peers are members of the overlay that the policy admits, with a name.

## Notes

### Names (the DNS of user devices)

- A service of a user device gets only a name below the device of its owner: `<svc>.<device>.<login>.<zone>`. This
  subtree already belongs to the user (plan 59 §3.6: no other owner gets a name below a login). No short name and no
  name directly in the zone, also not with an approval. Reasons: a user with the name `wiki.<zone>` collects the
  passwords of the colleagues; and a short name that goes from one user to another sends the stored cookies and
  credentials of the clients to the new owner. A service that needs a short name belongs on a server.
- "The name points to a wrong device" has three cases:
  - The address: an address is not used again while a certificate with it is valid (plan 15), and Nebula admits a
    peer only with a certificate for the address. An old answer of a cache thus gives no connection, not a wrong
    device. A publication keeps its address (plan 56 §5.4), so a service that starts again has the same address.
  - The name: it has the owner in it, and only the owner can publish it again.
  - A cache outside the stub resolver (a browser, the resolver of the OS) keeps an answer for the TTL (60 s for
    automatic names, plan 21). To check: the TTL of a service name of a user device, and a negative answer after
    the end of the service.
- Level 1 and 2 use the rules of plan 59: a name directly in the zone for a service of level 1 is the decision of the
  admin who makes it; in level 2 it needs `zone_names` or an approval.
- All web sites of the zone are one site for cookies (plan 59 §6.3). With level 3, each user with the right can run
  a web site in the zone and set a cookie for the other web sites. To check before level 3: a separate label for all
  user services does not help (the same site); a network that needs the separation has a zone below a public domain
  with an entry in the public suffix list (IDEA-0051), or uses cookies with the prefix `__Host-`.

### The scope and the consent of level 3

- Two approvals, of two parties. The admin: which users can publish, how many services (a small limit, for example
  3 for each device), to which audience (the default: only the other devices of the same user; then the groups
  that the admin lists), and the maximum lifetime. The server nodes enforce it (ADR-0014). The user: the consent
  on the device, enforced by the agent. The consent of the user is not a security control of the network; it
  protects the user against the tools on the own device.
- The audience of a user service must not be a group that the user selects freely: destination-only groups of the
  scope, as the groups of a namespace (plan 56 §8).
- A service of a user device has a lifetime (the default 8 hours, a technical default to decide) and ends at the
  end of the session of the user (logout, the user switch of plan 41) and at "Forget network". A stale publication
  is removed by the state machine, not only marked (plan 56 §6 only marks).
- The status of the agent, the tray and the app show "this device offers N services" at all times.
- A pre-approval names the local ports (a list or a range, never "all"), the audience and its end. It is a grant of
  the user (plan 47 §6) or a local setting of root; to decide.
- The main risk: a local port has often no authentication, because it is local (a database, a debug port, a
  development server with a shell). The feature opens such a port to other persons. The audience default (only the
  own devices) and the port list of the pre-approval limit the error.

### MCP

- MCP of a device only reads the local functions (plan 11), and MCP proposes; a person approves (ADR-0020, plan 55
  §3). "MCP makes a service inside a pre-approval" is the first change that MCP applies without a person. This
  needs a new decision.
- The attack: a prompt injection makes the assistant publish a local port. With the pre-approval, the damage has a
  limit: the listed ports, the listed audience (members of the overlay, never the internet), the lifetime. Without
  a port list in the pre-approval, the feature must not be in MCP.

### Technique

- The enrollment of the service device: in plan 56, the cluster proves the pod with a ServiceAccount token. Here the
  device key of the host signs the request, and the signer checks it against the publication that the voters signed
  (the host device is in it). A compromised host gets the service devices that are assigned to it, and no other.
- One device for each service (the model of plan 56, policy by group) or one service device for each host with
  ports (fewer addresses and certificates, policy only by port): to decide. The first one uses the code of plan 56.
- The proxy is a separate process without privileges (on Linux a systemd unit with `DynamicUser` and an address
  filter for the backends), not a part of the Nebula process of ADR-0009.
- The cluster object and the profile scope of level 2 are the same concept ("a publisher with a scope"). A plan
  must decide if they become one object type; ADR-0085 stays as it is.
- The platforms: Linux first (servers), then macOS and the BSDs. Windows and Android later or never (Android: a
  service on a phone has little use).
- The identity of the client for the backend: IDEA-0053 part 2 and IDEA-0055. For a backend on the same host, a
  local query of the agent ("which device and user is behind this connection of the proxy") is possible without
  certificates.
- A laptop sleeps and moves. The presence (plan 33) shows it; the documentation says that level 3 is not for a
  service that other persons depend on.
- The order of the work: level 1, then 2, then 3. Level 3 needs its own security review of the design.
- The owner decided on 2026-12-19 (question 515): no change of MCP. Plan 61 has no tool of MCP that publishes.

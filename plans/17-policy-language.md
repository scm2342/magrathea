# 17 – Policy language and compiler

This document defines the policy language (`.mgpolicy`) and how the compiler makes the Nebula firewall of each
host. It replaces the draft grammar in 02. Refer to 02, 08 (G7, invariants), 10 and 11 (effects).

## Language

One rule on each line. `#` starts a comment. Empty lines are permitted. A rule only adds access; the default is
deny. The order of the rules has no effect.

```
file      = { line }
line      = [ rule ] [ comment ] newline
rule      = "allow" "from" selectors "to" selectors ports
selectors = selector { "," selector }
selector  = "any" | kind ":" name
kind      = "group" | "user" | "device"                 (Phase 1)
          | "route" | "exit"                            (Phase 4; only after "to")
          | "node"                                      (release 0.9.1, question 116)
          | "tag"                                       (reserved)
ports     = port_item { "," port_item }
port_item = "any" | "icmp" | proto "/" range | range    (a bare range uses the proto of the item before it)
proto     = "tcp" | "udp"
range     = number | number "-" number                  (1–65535)
name      = DNS label (15)
```

Examples:

```
allow from group:developers to group:staging tcp/22,443
allow from user:alice to device:nas any
allow from any to group:lighthouses icmp
allow from group:ops to group:db tcp/5432, udp/53, icmp
```

## Meaning of the selectors

| Selector | As source (`from`) | As destination (`to`) |
|----------|--------------------|------------------------|
| `group:g` | devices and server nodes whose operational certificate has group `g` | devices and server nodes with group `g` |
| `user:u` | all devices of user `u` (group `u:u`) | all devices of user `u` |
| `device:d` | the device `d` (its certificate name) | the device `d` |
| `node:n` | the server node `n` (its certificate name) | the server node `n` |
| `any` | **each device with an operational certificate** (group `mg:member`) | each device |

- **`any` never means Nebula `host: any`.** Nebula `any` also matches the bootstrap certificates of quarantined
  devices. Thus, each operational certificate has the system group `mg:member`, and `any` as a source compiles
  to `group: mg:member`. The compiler never emits `host: any` or `group: any` for a policy rule, and it refuses an
  inbound rule with them (release 0.13, F19 of plan 30). The name `any` is reserved (15); `group:any` of a group
  from an older release matches nothing, with a warning.
- The groups of a device (in its operational certificate) are: the groups of its profile, its own groups, the
  groups of its owner, `u:<owner>`, and `mg:member`. The bootstrap certificate has only `mg:bootstrap`.
- **The device of a Kubernetes Service** (release 0.47, plan 56 §11.1) has `mg:service` in place of `mg:member`, the
  groups of the profile of its cluster and the groups of its publication. Thus `any` as a source does not select it,
  and `any` as a destination does (the compiler adds the inbound rules to it). The server nodes accept `mg:service`
  at the API port (an invariant) when the network has a cluster. A host with `mg:service` and `mg:member`, or a
  server node with `mg:service`, is an error of the model.
- References to groups, users or devices that do not exist are errors. This finds typing errors. A rule for a
  group without members is valid. The FSM checks the references when a change set sets the policy, after all
  operations of the change set (so a change set can make a group and use it). A later deletion of a group or a
  revocation of a device is never blocked by the policy: the compiler then matches nothing for the reference,
  and warns.
- `device:d` as a source matches only an operational certificate of `d`. If `d` has none (pending, quarantined,
  suspended), the rule does not apply to it, and the compiler warns. The bootstrap certificate has the device ID
  as its name (02); thus `host: <FQDN>` never matches a bootstrap certificate.
- `device:<svc>.<ns>.<cluster>` (release 0.47, plan 56 §7.1) selects the device of a Kubernetes Service: the only
  device name with dots (three DNS labels). It is only permitted after `to` (§11.1 of plan 56: a proxy never gets
  access by a rule). The FSM accepts it only when all server nodes report the feature `policy/k8s-device`; the
  reference is valid from the publication of the Service, before the first enrollment of its proxy.
- `node:n` (release 0.9.1, question 116) selects a server node by its name (`<node>.<zone>` in the DNS); a node
  is never a device, so `device:` never selects it. The FSM accepts it only when all server nodes report the
  feature `policy/node`, and only for an active node. A grant on a server node (also from `to any`; not the
  invariant of the API port) has the risk class high, and the review warns: the node has a CA key, so each open
  port makes the attack surface of the CA larger (ADR-0002).
- `tag:` gives the error "not available in this version" until its phase. `route:` and `exit:` are available
  from release 0.7 (24); they are destinations only, and the FSM accepts them only when all server nodes have
  release 0.7 (release 0.6 does not parse them).

## Compiler output for each host

For each host H and each rule whose destination contains H, and for each source selector, the compiler emits
one Nebula inbound rule:

| Source | Nebula rule |
|--------|-------------|
| `group:g` | `group: g` |
| `user:u` | `group: u:u` |
| `device:d` | `host: <certificate name of d>` |
| `any` | `group: mg:member` |

- One Nebula rule for each source selector and each port item. (Nebula `groups: [a, b]` means "a **and** b"; a
  list of selectors means "or".)
- An ICMP rule has no `port` (Nebula 1.12 warns about a port in an ICMP rule).
- `firewall.outbound`: `any` (Nebula convention), or the strict outbound rules of the profile (02).
- The compiler adds the **invariants** of 08 G7 last. Examples: the Magrathea API port of the server nodes for
  `mg:bootstrap` and `mg:member`; `pki.disconnect_invalid: true`; the lighthouses and the server nodes in
  `static_host_map`.
- The output is sorted, so that the same input always gives the same bytes and the same content hash.
- **Scope of the compiler** (Phase 1 step 5, `internal/policy`): the compiler makes the parts that the policy
  and the host invariants decide: `firewall.inbound`, `firewall.outbound` and `pki.disconnect_invalid`. Its input
  is the policy and a model of the hosts (certificate name, groups, operational or not, server node, strict
  outbound) and the API port. The server adds the parts of the topology and their invariants (CA bundle,
  `static_host_map`, lighthouses, blocklist) when it makes the configuration bundle (step 6, plan 18).
- Strict outbound: the outbound rules of a host are the inbound rules of the other hosts that accept its
  certificate, with `host: <certificate name of the peer>`. Without strict outbound: `any` (the Nebula convention;
  not a policy rule).
- **Routes** (release 0.7, 24): for a destination `route:r`, the compiler emits the rules on each gateway of `r`
  with an operational certificate, one for each network of `r`, with `local_cidr: <network>`. Each host that a
  source selector of the rule matches gets `tun.unsafe_routes` for the networks of `r`, through the overlay
  addresses of the gateways (the same IP version) with their weights; a gateway of `r` does not get them. A rule
  with `local_cidr` does not admit a host to the gateway itself (zone view, explain). In the effects, a grant has
  the network (`… to 192.168.10.0/24`). The outbound rules of a gateway have `local_cidr: any`: with unsafe
  networks in its certificate, Nebula applies a rule without `local_cidr` only to the overlay addresses, and the
  traffic from the site must leave too (the nftables block of the agent decides). The output for a policy and a
  network without routes is the same as before: the compiler version stays 1.
- **Exit nodes** (release 0.7, 24): for a destination `exit:e`, the compiler emits the rules on the exit node, one
  for each public range (`local_cidr`), never for its private networks (ADR-0027). The hosts that a source
  selector matches can use `e`; their agent makes the unsafe route to the selected exit node.

## Effects (review, 11)

- The effect of a policy is the set of triples (source principal, destination host, protocol/port range). A
  source principal is what a certificate carries: a group (also `u:<login>` and `mg:member`) or a certificate
  name. The compiler calculates it from the compiled inbound rules, not from IP addresses. (Triples of devices
  do not scale: with 100,000 devices, a rule from `any` to `any` gives 10^10 pairs.) A change of the members of
  a principal is a change of certificates, which is also part of the effects.
- The **reachability diff** of a change set is the difference of the two sets. The review shows it grouped, for
  example: "group:developers gets tcp/22 to 14 hosts (group:staging)".
- The effects hash (16) is the SHA-256 of the sorted diff and of the list of changed hosts and certificates, with
  the compiler version (`internal/policy`, `Effects.Hash`). Changed hosts: hosts whose compiler output changes.
  Changed certificates: hosts whose operational certificate changes (name, groups, operational or not).
- The compiler has a version. A change of its output for the same input is a new compiler version and a new
  version of `ApplyChangeSet` (16).

## Limits

- At most 10,000 rules and 1 MiB of policy text in Phase 1. More is an error.
- A warning in the review (not an error): a rule that gives `any` to `any`, and a rule whose effect is larger than
  a threshold (default: 50 hosts) (11, risk class).

## Tests

Golden tests: example policies and their compiled Nebula firewalls (14). Property tests: the invariants are always
present; `host: any` never appears for a policy rule; the reachability diff of a policy with itself is empty. A
reference interpreter of this document is compared with the compiled firewall (with the Nebula match: `host` and
`group` are alternatives) for random models and policies; strict outbound is compared with the inbound rules of
the peers; the output does not depend on the order of the input.

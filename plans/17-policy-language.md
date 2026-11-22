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
| `group:g` | devices whose operational certificate has group `g` | devices with group `g` |
| `user:u` | all devices of user `u` (group `u:u`) | all devices of user `u` |
| `device:d` | the device `d` (its certificate name) | the device `d` |
| `any` | **each device with an operational certificate** (group `mg:member`) | each device |

- **`any` never means Nebula `host: any`.** Nebula `any` also matches the bootstrap certificates of quarantined
  devices. Thus, each operational certificate has the system group `mg:member`, and `any` as a source compiles
  to `group: mg:member`. The compiler never emits `host: any` for a policy rule.
- The groups of a device (in its operational certificate) are: the groups of its profile, its own groups, the
  groups of its owner, `u:<owner>`, and `mg:member`. The bootstrap certificate has only `mg:bootstrap`.
- References to groups, users or devices that do not exist are errors. This finds typing errors. A rule for a
  group without members is valid.
- `route:`, `exit:` and `tag:` give the error "not available in this version" until their phase.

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
- `firewall.outbound`: `any` (Nebula convention), or the strict outbound rules of the profile (02).
- The compiler adds the **invariants** of 08 G7 last. Examples: the Magrathea API port of the server nodes for
  `mg:bootstrap` and `mg:member`; `pki.disconnect_invalid: true`; the lighthouses and the server nodes in
  `static_host_map`.
- The output is sorted, so that the same input always gives the same bytes and the same content hash.

## Effects (review, 11)

- The effect of a policy is the set of triples (source device, destination device, protocol/port range). The
  compiler calculates it from the groups of the certificates, not from IP addresses.
- The **reachability diff** of a change set is the difference of the two sets. The review shows it grouped, for
  example: "group:developers gets tcp/22 to 14 hosts (group:staging)".
- The effects hash (16) is the SHA-256 of the sorted diff and of the list of changed hosts and certificates.
- The compiler has a version. A change of its output for the same input is a new compiler version and a new
  version of `ApplyChangeSet` (16).

## Limits

- At most 10,000 rules and 1 MiB of policy text in Phase 1. More is an error.
- A warning in the review (not an error): a rule that gives `any` to `any`, and a rule whose effect is larger than
  a threshold (default: 50 hosts) (11, risk class).

## Tests

Golden tests: example policies and their compiled Nebula firewalls (14). Property tests: the invariants are always
present; `host: any` never appears for a policy rule; the reachability diff of a policy with itself is empty.

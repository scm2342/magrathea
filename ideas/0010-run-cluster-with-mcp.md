# IDEA-0010: Devshell command run-cluster with MCP

- Status: New
- Date: 2026-11-24
- Related ADRs: ADR-0020 (the MCP server examines the test network), ADR-0032 (the network tests run in NixOS VMs
  or network namespaces)

## Idea

A devshell command `run-cluster` starts a local test network: some server nodes and devices in network namespaces
or NixOS VMs, with one MCP endpoint for all nodes. An AI tool can then examine and change the test network during
development.

## Reason

With more than one server node (Phase 3), problems of the cluster (Raft, replication, the CA of each node) are
hard to see. An AI tool with MCP access to all nodes can help to find them.

## Notes

- Moved from Phase 2 to Phase 3 (question 93): with one server node, it gives little.
- It needs the MCP server of release 0.5 (plan 22), and later the Streamable HTTP endpoint (Phase 7) or one
  `magrathea mcp` for each node.

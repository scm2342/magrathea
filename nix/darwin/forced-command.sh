#!/bin/sh
# The forced command of the test account on the Mac (plan 51, question 390). In ~/.ssh/authorized_keys of the account:
#   command="/usr/local/libexec/magrathea-level-b",no-port-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA…
# and in /etc/sudoers.d/magrathea-level-b (visudo -f):
#   <account> ALL=(root) NOPASSWD: /nix/store/*-darwin-level-b/bin/darwin-level-b
# The agent sends only the store path of a build of darwin-level-b; this script accepts nothing else.
# Remove the key before the Mac joins the real network of the owner (level C); the key is in practice root.
set -eu
cmd=${SSH_ORIGINAL_COMMAND:-}
case "$cmd" in
/nix/store/[0-9a-z]*-darwin-level-b/bin/darwin-level-b) ;;
*) echo "only a store path of darwin-level-b" >&2; exit 2 ;;
esac
case "$cmd" in *[!0-9a-zA-Z/._-]*) echo "unexpected characters" >&2; exit 2 ;; esac
[ -x "$cmd" ] || { echo "$cmd is not on this Mac (nix build through the remote builder first)" >&2; exit 2; }
exec sudo -n "$cmd"

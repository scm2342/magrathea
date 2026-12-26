# The integration test of level B on the Mac of the owner (plan 51 §4, questions 388 to 390): as root, without a
# desktop session. A test network of some minutes on the Mac itself: a server node whose Nebula has no TUN device
# (a second utun with the same overlay route fails on macOS; the lighthouse answers a ping itself), and the device of
# the build under test, installed with `magrathea install`. The report goes to stdout; the exit code is 0 only when
# each step passed. All files of the test go at the end, also after a failure.
#
# The forced command of the test account runs it (nix/darwin/forced-command.sh); the Nix package darwin-level-b gives
# the magrathea of the build under test, oathtool and curl in the PATH.

set -uo pipefail

[ "$(uname -s)" = Darwin ] || { echo "level B: only on macOS" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "level B: root is necessary" >&2; exit 2; }
if [ -e /Library/LaunchDaemons/org.magrathea.service.plist ]; then
  # Question 390: level B runs only on a Mac that is not in the real network of the owner.
  echo "level B: this Mac has an installation of Magrathea; level B runs only on a Mac without one" >&2
  exit 2
fi

T=$(mktemp -d /tmp/mg-levelb.XXXXXX)
NET=levelb
NODE=levelb-node
DEV=levelb-mac
NODE_IP=10.87.0.1
pids=()
failed=0

say() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
# has <text> <command…>: the output of the command has the text. Not `command | grep -q`: grep -q ends at the first
# match, the command gets SIGPIPE, and pipefail reports a failure.
has() {
  local want=$1 out
  shift
  out=$("$@" 2>&1)
  grep -q -- "$want" <<<"$out"
}
pass() { say "PASS: $*"; }
fail() { say "FAIL: $*"; failed=1; }
# wait_for <seconds> <command…>: run the command each second until it succeeds.
wait_for() {
  local n=$1
  shift
  for _ in $(seq "$n"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

cleanup() {
  say "cleanup"
  magrathea uninstall -purge >"$T/uninstall.out" 2>&1 || cat "$T/uninstall.out"
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
  sleep 2
  for p in "${pids[@]}"; do kill -9 "$p" 2>/dev/null; done
  if grep -ls '^# Magrathea' /etc/resolver/* 2>/dev/null; then
    fail "a file of Magrathea stays in /etc/resolver"
  fi
  if [ -e /Library/LaunchDaemons/org.magrathea.service.plist ] || [ -e /Library/LaunchAgents/org.magrathea.tray.plist ] ||
    [ -e /var/db/magrathea ] || [ -L /usr/local/bin/magrathea ]; then
    fail "the installation stays after uninstall -purge"
  fi
  if has "[Excluded]" tmutil isexcluded /var/db/magrathea; then fail "the exclusion of Time Machine stays"; fi
  rm -rf "$T" /var/run/magrathea-server
  if [ "$failed" -eq 0 ]; then say "RESULT: PASS"; else say "RESULT: FAIL"; fi
}
trap cleanup EXIT

say "level B: $(magrathea version) on $(sw_vers -productName) $(sw_vers -productVersion) $(uname -m)"

# 1. The test node: the root key in the same process (a lab, ADR-0044), the keys as files (no signer).
echo 'level b passphrase' >"$T/pass"
if magrathea server init -dir "$T/node" -network "$NET" -owner owner -node-name "$NODE" -endpoint 127.0.0.1 \
  -cidr4 10.87.0.0/16 -root-on-node -root-key "$T/root.key" -root-passphrase-file "$T/pass" \
  -nebula-socket "$T/node-nebula.sock" >"$T/init.out" 2>&1; then
  pass "server init"
else
  fail "server init"; cat "$T/init.out"; exit 1
fi
magrathea server run -dir "$T/node" -dns=false -allow-plain-keys -metrics-listen 127.0.0.1:19464 >"$T/server.log" 2>&1 &
pids+=($!)
if wait_for 60 curl -sfk https://127.0.0.1:4242/healthz; then pass "server run"; else
  fail "server run"; tail -n 30 "$T/server.log"; exit 1
fi
# The Nebula of the node without a TUN device: a second file of the configuration folder wins.
wait_for 60 test -s "$T/node/nebula/current/nebula.yml" || { fail "no nebula.yml of the node"; exit 1; }
mkdir "$T/nodecfg"
ln -s "$T/node/nebula/current/nebula.yml" "$T/nodecfg/00-node.yml"
printf 'tun:\n  disabled: true\n' >"$T/nodecfg/zz-tun.yml"
magrathea nebula -resolved=false -config "$T/nodecfg" >"$T/node-nebula.log" 2>&1 &
pids+=($!)
if wait_for 30 test -S "$T/node-nebula.sock"; then pass "the Nebula of the node"; else
  fail "the Nebula of the node"; tail -n 30 "$T/node-nebula.log"; exit 1
fi

# 2. The device: the launchd daemon, the join through the agent.
if magrathea install >"$T/install.out" 2>&1; then pass "install"; else fail "install"; cat "$T/install.out"; exit 1; fi
# The tray of all users: the LaunchAgent; with a user at the screen, the tray runs in the session of that user.
if plutil -lint /Library/LaunchAgents/org.magrathea.tray.plist >/dev/null &&
  grep -q '<string>/Library/Magrathea/bin/magrathea</string>' /Library/LaunchAgents/org.magrathea.tray.plist; then
  pass "the LaunchAgent of the tray"
else
  fail "the LaunchAgent of the tray"; cat "$T/install.out"
fi
console=$(stat -f %u /dev/console)
if [ "$console" != 0 ]; then
  if wait_for 30 launchctl print "gui/$console/org.magrathea.tray"; then pass "the tray runs for the user at the screen"; else
    fail "the tray does not run for the user at the screen"; cat "$T/install.out"
  fi
fi
# Release 0.44: the state folder (plain key files, ADR-0081) is not in Time Machine.
if has "[Excluded]" tmutil isexcluded /var/db/magrathea; then pass "the state folder is excluded from Time Machine"; else
  fail "the state folder is in Time Machine"; tmutil isexcluded /var/db/magrathea
fi
if wait_for 60 test -S /var/run/magrathea-agent/agent.sock; then pass "the agent socket"; else
  fail "the agent socket"; tail -n 30 /var/log/magrathea.log; exit 1
fi
if magrathea join -yes -name "$DEV" "$T/node/owner.mgjoin" >"$T/join.out" 2>&1 && grep -q "State: active" "$T/join.out"; then
  pass "join through the agent"
else
  fail "join"; cat "$T/join.out"; tail -n 30 /var/log/magrathea.log; exit 1
fi
running() { has "Nebula:      running" magrathea status; }
if wait_for 60 running; then pass "Nebula of the device runs"; else fail "Nebula of the device"; magrathea status; fi
if has '^utun' ifconfig; then pass "a utun device"; else fail "no utun device"; fi
if [ -f "/etc/resolver/$NET.internal" ] && grep -q '^# Magrathea' "/etc/resolver/$NET.internal"; then
  pass "/etc/resolver/$NET.internal"
else
  fail "no /etc/resolver/$NET.internal"; ls -l /etc/resolver 2>&1
fi
# ADR-0081: the device keys are files (no keychain): the signing key 0600, the Nebula key 0640 (group _magrathea).
if [ "$(stat -f %Lp /var/db/magrathea/keys/signing.key 2>/dev/null)" = 600 ] &&
  [ "$(stat -f %Lp /var/db/magrathea/keys/nebula.key 2>/dev/null)" = 640 ] &&
  [ -z "$(find /var/db/magrathea/keys -name '*.enc')" ]; then
  pass "the device keys are files with the modes 0600 and 0640"
else
  fail "the device keys"; find /var/db/magrathea/keys -type f -exec ls -l {} +
fi

# 3. The owner: credentials with TOTP, the login, a policy that permits ICMP to the node.
mkfifo "$T/code"
(magrathea credential -password-file "$T/pass" -totp-secret-out "$T/totp" setup 0<>"$T/code" >"$T/setup.out" 2>&1
  echo $? >"$T/setup.rc") &
wait_for 60 test -s "$T/totp" && oathtool --totp -b "$(cat "$T/totp")" >"$T/code"
wait_for 60 test -s "$T/setup.rc"
if [ "$(cat "$T/setup.rc" 2>/dev/null)" = 0 ]; then pass "credential setup"; else fail "credential setup"; cat "$T/setup.out"; exit 1; fi
first=$(oathtool --totp -b "$(cat "$T/totp")")
wait_for 40 sh -c "[ \"\$(oathtool --totp -b \$(cat '$T/totp'))\" != '$first' ]"
if oathtool --totp -b "$(cat "$T/totp")" | magrathea login -password-file "$T/pass" >"$T/login.out" 2>&1; then
  pass "login"
else
  fail "login"; cat "$T/login.out"; exit 1
fi
printf 'allow from device:%s to node:%s icmp\n' "$DEV" "$NODE" >"$T/policy.mgpolicy"
if magrathea admin -yes policy set "$T/policy.mgpolicy" >"$T/policy.out" 2>&1; then pass "policy set"; else
  fail "policy set"; cat "$T/policy.out"
fi

# 4. The overlay: a ping through the tunnel; the name through /etc/resolver.
if wait_for 60 ping -c 1 -t 2 "$NODE_IP"; then pass "ping $NODE_IP through the tunnel"; else fail "ping $NODE_IP"; fi
# The name of the device itself (<device>.<user>.<zone>): first at the stub resolver, then through macOS.
DEV_IP=$(magrathea status 2>&1 | awk '/^Operational:/ { print $2; exit }')
OWN="$DEV.owner.$NET.internal"
if has "$DEV_IP" dig +short +time=2 +tries=2 -p 15353 @"$DEV_IP" "$OWN"; then pass "the stub resolver answers $OWN"; else
  fail "the stub resolver on $DEV_IP does not answer $OWN"; dig +time=2 +tries=1 -p 15353 @"$DEV_IP" "$OWN" 2>&1 | tail -n 15
  grep -i 'stub' /var/log/magrathea.log | tail -n 5
fi
if wait_for 5 has "$DEV_IP" dscacheutil -q host -a name "$OWN"; then pass "$OWN resolves through /etc/resolver"; else
  fail "$OWN does not resolve through macOS"; scutil --dns | grep -A4 "$NET.internal"
fi
if has "$NODE_IP" dscacheutil -q host -a name "$NODE.$NET.internal"; then pass "$NODE.$NET.internal resolves"; else
  fail "$NODE.$NET.internal does not resolve"; dig +time=2 +tries=1 -p 15353 @"$DEV_IP" "$NODE.$NET.internal" 2>&1 | tail -n 15
fi

# 5. Disconnect and connect (ADR-0066): Nebula stops and the resolver file goes; then both come back.
if magrathea disconnect >"$T/disc.out" 2>&1 && wait_for 30 sh -c "! ping -c 1 -t 1 $NODE_IP" &&
  wait_for 30 sh -c "[ ! -e /etc/resolver/$NET.internal ]"; then
  pass "disconnect"
else
  fail "disconnect"; cat "$T/disc.out"
fi
if magrathea connect >"$T/conn.out" 2>&1 && wait_for 60 ping -c 1 -t 2 "$NODE_IP"; then pass "connect"; else
  fail "connect"; cat "$T/conn.out"
fi

# 6. The exit node is not available on macOS (question 405): the device says it.
if has . magrathea exit; then pass "magrathea exit answers"; else fail "magrathea exit"; fi

# 7. An update: install again while the daemon runs (launchd removes the old job some time after bootout); the
# device comes back with its keys.
if magrathea install >"$T/reinstall.out" 2>&1 && wait_for 60 running && wait_for 60 ping -c 1 -t 2 "$NODE_IP"; then
  pass "install again (an update)"
else
  fail "install again"; cat "$T/reinstall.out"; tail -n 30 /var/log/magrathea.log
fi
if [ "$(readlink /usr/local/bin/magrathea)" = /Library/Magrathea/bin/magrathea ]; then pass "/usr/local/bin/magrathea"; else
  fail "no link /usr/local/bin/magrathea"; ls -l /usr/local/bin/magrathea
fi

# 8. Release 0.44: the local hooks (install -hooks): the service runs them as root at the events; install without the
# flag keeps them; -hooks=false turns them off.
HOOK=/etc/magrathea/hooks.d/50-levelb
[ -d /etc/magrathea ] || made_etc=1
mkdir -p /etc/magrathea/hooks.d && chmod 0755 /etc/magrathea /etc/magrathea/hooks.d
printf '%s\n' '#!/bin/sh' "echo \"\$1 \$(id -u)\" >> $T/hooks.log" >"$HOOK" && chmod 0755 "$HOOK"
hook_seen() { grep -q "^$1 0\$" "$T/hooks.log" 2>/dev/null; }
if magrathea install -hooks >"$T/hooks-install.out" 2>&1 && wait_for 60 pgrep -f 'magrathea [h]ooks' &&
  wait_for 60 hook_seen start; then
  pass "install -hooks: the hooks run as root"
else
  fail "install -hooks"; cat "$T/hooks-install.out" "$T/hooks.log" 2>&1; tail -n 30 /var/log/magrathea.log
fi
if magrathea disconnect >/dev/null 2>&1 && wait_for 60 hook_seen disconnected && magrathea connect >/dev/null 2>&1 &&
  wait_for 120 hook_seen connected; then
  pass "the hooks get disconnected and connected"
else
  fail "the events of the hooks"; cat "$T/hooks.log" 2>&1; tail -n 30 /var/log/magrathea.log
fi
if magrathea install >/dev/null 2>&1 && grep -q '<string>-hooks</string>' /Library/LaunchDaemons/org.magrathea.service.plist &&
  wait_for 60 pgrep -f 'magrathea [h]ooks'; then
  pass "install without -hooks keeps the hooks"
else
  fail "install without -hooks"
fi
if magrathea install -hooks=false >/dev/null 2>&1 && wait_for 60 running && wait_for 30 sh -c "! pgrep -f 'magrathea [h]ooks'"; then
  pass "install -hooks=false turns the hooks off"
else
  fail "install -hooks=false"
fi
rm -f "$HOOK"
rmdir /etc/magrathea/hooks.d 2>/dev/null
[ -n "${made_etc:-}" ] && rmdir /etc/magrathea 2>/dev/null

say "the log of the service (the last lines):"
tail -n 20 /var/log/magrathea.log
[ "$failed" -eq 0 ]

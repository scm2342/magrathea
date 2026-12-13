# The test of level C on the Mac of the owner (plan 51, question 389): the steps that need the desktop session. The
# script guides the owner step by step: it does the commands, asks what the owner sees, and writes a report. The owner
# runs it in Terminal as the own user (not as root; sudo asks for the password once), then copies the report to
# .cache/darwin-test/ of the repository.
#
# The Mac joins the real network of the owner. Thus the test key of level B must be gone first (question 390): the
# script stops when the sudoers file of the test account is still there.

set -uo pipefail

[ "$(uname -s)" = Darwin ] || { echo "level C: only on macOS" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo "level C: run it as your own user in Terminal, not as root" >&2; exit 2; }
if [ -e /etc/sudoers.d/magrathea-level-b ] || [ -e /usr/local/libexec/magrathea-level-b ]; then
  cat >&2 <<'EOF'
level C: the test account of level B is still on this Mac. Remove it before the Mac joins your real network:
  sudo rm /etc/sudoers.d/magrathea-level-b /usr/local/libexec/magrathea-level-b
  sudo sysadminctl -deleteUser magtest     # or at least: remove its key from ~magtest/.ssh/authorized_keys
EOF
  exit 2
fi

REPORT="$HOME/magrathea-level-c-$(date -u +%Y%m%dT%H%M%SZ).txt"
T=$(mktemp -d /tmp/mg-levelc.XXXXXX)
failed=0
tray_pid=

exec > >(tee "$REPORT") 2>&1

say() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
pass() { say "PASS: $*"; }
fail() { say "FAIL: $*"; failed=1; }
skip() { say "SKIP: $*"; }
# step <title>: a heading for the owner.
step() { printf '\n=== %s ===\n' "$*"; }
# ask <question>: yes or no from the owner (the terminal, not stdin of a pipe); a "no" asks for a note.
ask() {
  local a note
  while true; do
    printf '%s [y/n] ' "$1"
    read -r a </dev/tty || a=n
    case "$a" in
    y | Y | yes) pass "$1"; return 0 ;;
    n | N | no)
      printf 'What did you see? '
      read -r note </dev/tty || note=
      fail "$1 (the owner: $note)"
      return 1
      ;;
    esac
  done
}
# pause <text>: the owner does something, then presses Enter.
pause() {
  printf '%s\n(Enter when done) ' "$*"
  read -r _ </dev/tty || true
}
wait_for() {
  local n=$1
  shift
  for _ in $(seq "$n"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
has() {
  local want=$1 out
  shift
  out=$("$@" 2>&1)
  grep -q -- "$want" <<<"$out"
}
# The status through the agent socket: "Device:      <name> (<id>), network <net>, state active".
is_joined() { has ", state active" magrathea status; }
nebula_runs() { has "Nebula:      running" magrathea status; }
nebula_stopped() { ! nebula_runs; }
start_tray() {
  magrathea tray >"$T/tray.log" 2>&1 &
  tray_pid=$!
  sleep 3
  if kill -0 "$tray_pid" 2>/dev/null; then pass "magrathea tray runs"; else
    fail "magrathea tray stopped"; cat "$T/tray.log"
  fi
}

finish() {
  [ -n "$tray_pid" ] && kill "$tray_pid" 2>/dev/null
  if [ -s "$T/tray.log" ]; then
    say "the log of the tray (the last lines):"
    tail -n 20 "$T/tray.log"
  fi
  rm -rf "$T"
  if [ "$failed" -eq 0 ]; then say "RESULT: PASS"; else say "RESULT: FAIL"; fi
  printf '\nThe report: %s\nCopy it to .cache/darwin-test/ of the repository.\n' "$REPORT"
}
trap finish EXIT

say "level C: $(magrathea version) on $(sw_vers -productName) $(sw_vers -productVersion) $(uname -m)"

step "1. The installation"
if [ -e /Library/LaunchDaemons/org.magrathea.service.plist ]; then
  say "Magrathea is installed already: sudo magrathea install installs the binary of this test again"
fi
if sudo "$(command -v magrathea)" install; then pass "sudo magrathea install"; else fail "sudo magrathea install"; exit 1; fi
if wait_for 60 test -S /var/run/magrathea-agent/agent.sock; then pass "the agent socket"; else
  fail "the agent socket"; exit 1
fi
if has /Library/Magrathea/bin cat /etc/paths.d/magrathea; then pass "/etc/paths.d/magrathea"; else fail "/etc/paths.d/magrathea"; fi

step "2. The tray before the join"
joined=0
if is_joined; then
  joined=1
  say "this Mac is joined already: the join through the tray is not tested"
fi
start_tray
ask "An icon of Magrathea is in the menu bar (at the top right of the screen)?"
if [ "$joined" -eq 0 ]; then
  ask "A click on the icon shows a menu with 'Not joined to a network' and 'Join a network…'?"

  step "3. The join through the tray"
  say "Make an invitation for this Mac on another device of yours: \"Add a device\" in the web GUI, the TUI or the"
say "Android app (the MGJ1: text or the join link), or: magrathea admin token create -user <you> -out mac.mgjoin."
  pause "Then click 'Join a network…' in the menu of the icon, and join in the browser page that opens."
  say "waiting up to 120 seconds for the join"
  if wait_for 120 is_joined; then pass "the Mac is joined"; else
    fail "the Mac is not joined"; magrathea status; exit 1
  fi
else
  skip "the join through the tray (joined already)"
fi
say "waiting up to 60 seconds for Nebula"
if wait_for 60 nebula_runs; then pass "Nebula runs"; else fail "Nebula does not run"; magrathea status; fi

step "4. The command and the keys"
if [ "$(readlink /usr/local/bin/magrathea)" = /Library/Magrathea/bin/magrathea ]; then
  pass "/usr/local/bin/magrathea (the command in the PATH)"
else
  fail "no link /usr/local/bin/magrathea: $(ls -l /usr/local/bin/magrathea 2>&1)"
fi
# ADR-0081: the device keys are files (no keychain), only for root and _magrathea.
if [ "$(sudo stat -f %Lp /var/db/magrathea/keys/signing.key 2>/dev/null)" = 600 ] && ! cat /var/db/magrathea/keys/signing.key >/dev/null 2>&1; then
  pass "the signing key is a file of mode 0600 that this user can not read"
else
  fail "the signing key: $(sudo ls -l /var/db/magrathea/keys 2>&1)"
fi

step "5. The menu of the tray"
ask "The icon changed to 'connected', and the tooltip of the icon names the network?"
ask "The menu shows the state, 'Open Magrathea', 'Notifications…', 'Add a device…', 'Forget network…', 'Disconnect', 'Reconnect all tunnels', 'Log in' and 'Quit the tray'?"
pause "Click 'Open Magrathea' in the menu."
ask "The web GUI of Magrathea opened in the browser?"

step "6. Disconnect and connect"
pause "Click 'Disconnect' in the menu."
say "waiting up to 30 seconds for the stop of Nebula"
if wait_for 30 nebula_stopped; then pass "disconnect through the tray"; else fail "Nebula still runs after Disconnect"; fi
ask "The icon shows 'disconnected', and the menu has 'Connect' instead of 'Disconnect'?"
pause "Click 'Connect' in the menu."
say "waiting up to 60 seconds for Nebula"
if wait_for 60 nebula_runs; then pass "connect through the tray"; else fail "Nebula does not run after Connect"; fi

step "7. The overlay network"
printf 'The name of another device or node of your network to ping (for example node1.mynet.internal; empty: skip): '
read -r peer </dev/tty || peer=
if [ -n "$peer" ]; then
  if wait_for 10 has "ip_address" dscacheutil -q host -a name "$peer"; then pass "$peer resolves through /etc/resolver"; else
    fail "$peer does not resolve"; scutil --dns | grep -B1 -A4 '\.internal' | head -n 20
  fi
  if ping -c 3 -t 10 "$peer" >"$T/ping.out" 2>&1; then pass "ping $peer"; else fail "ping $peer"; cat "$T/ping.out"; fi
else
  skip "the ping of another device"
fi
if has . magrathea exit; then pass "magrathea exit answers: $(magrathea exit 2>&1 | head -n 1)"; else fail "magrathea exit"; fi

step "8. The notifications"
say "When the connection is lost for more than one minute, the tray sends a notification."
pause "Turn Wi-Fi off (and unplug a network cable) now."
say "waiting 90 seconds"
sleep 90
ask "A notification 'Magrathea' (from 'Script Editor') says 'Not connected: no tunnel to a server node'?"
pause "Turn Wi-Fi on again."
ask "Some seconds later, a notification says 'Magrathea: connected again'?"

step "9. The autostart"
kill "$tray_pid" 2>/dev/null
tray_pid=
if magrathea tray -install-autostart; then pass "magrathea tray -install-autostart"; else fail "-install-autostart"; fi
launchctl bootout "gui/$(id -u)/org.magrathea.tray.user" 2>/dev/null
if [ -f "$HOME/Library/LaunchAgents/org.magrathea.tray.user.plist" ] &&
  launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.magrathea.tray.user.plist" 2>"$T/boot.err"; then
  pass "the LaunchAgent of the tray is loaded"
else
  fail "the LaunchAgent of the tray"; cat "$T/boot.err"
fi
ask "The icon of Magrathea is in the menu bar again (started by launchd)?"
say "Log out and in later (or restart the Mac): the icon must come back. Write the result into the report by hand."

step "10. Not tested here"
skip "Gatekeeper and the Homebrew tap: they need the release tarball (after the tag of 0.39)"
say "Keep the Mac in the network for some days, then add your notes to the end of the report."

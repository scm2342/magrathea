package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The installation of OpenBSD and FreeBSD (plan 57 §4.1): one rc.d service `magrathea` runs `magrathea service`, the
// root supervisor. The functions of this file are pure (the tests run on each system); install_bsd.go uses them.
const (
	bsdBinDir = "/usr/local/sbin"
	bsdUser   = "_magrathea"
	rcName    = "magrathea"
)

// rcScriptPath is the rc.d script of the device service.
func rcScriptPath(goos string) string { return rcScriptPathOf(goos, rcName) }

// rcScriptPathOf is the rc.d script of the service name: OpenBSD has the scripts of the packages in /etc/rc.d,
// FreeBSD in /usr/local/etc/rc.d.
func rcScriptPathOf(goos, name string) string {
	if goos == "freebsd" {
		return "/usr/local/etc/rc.d/" + name
	}
	return "/etc/rc.d/" + name
}

// rcSafeDir is a folder that the rc.d script can have without quotes.
var rcSafeDir = regexp.MustCompile(`^/[A-Za-z0-9/._+-]*$`)

// rcScript is the rc.d script that runs binDir/magrathea service (-hooks: also the local hooks). OpenBSD: rc.subr
// starts the service in the background (it does not fork), and its early output goes to syslog. FreeBSD: daemon(8)
// starts it again after a stop (as KeepAlive of launchd), sends its early output to syslog, and closes the output
// of the caller (-f: else rc.d and magrathea install wait for its end). The service writes its own log (serviceLog).
func rcScript(goos, binDir string, hooks bool) ([]byte, error) {
	args := "service"
	if hooks {
		args += " -hooks"
	}
	return rcScriptOf(goos, binDir, rcName, args)
}

// rcScriptOf is the rc.d script of the service name that runs binDir/magrathea with args (rcScript).
func rcScriptOf(goos, binDir, name, args string) ([]byte, error) {
	if !rcSafeDir.MatchString(binDir) {
		return nil, fmt.Errorf("-bin-dir %q: only an absolute folder with the characters A-Z a-z 0-9 / . _ + -", binDir)
	}
	bin := filepath.Join(binDir, "magrathea")
	if goos == "freebsd" {
		return []byte(`#!/bin/sh
#
# The service of Magrathea (magrathea install writes this file; magrathea uninstall removes it).
#
# PROVIDE: ` + name + `
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="` + name + `"
rcvar="` + name + `_enable"
load_rc_config $name
: ${` + name + `_enable:="NO"}

pidfile="/var/run/` + name + `.pid"
command="/usr/sbin/daemon"
command_args="-f -r -S -T ` + name + ` -P ${pidfile} ` + bin + " " + args + `"

run_rc_command "$1"
`), nil
	}
	return []byte(`#!/bin/ksh
#
# The service of Magrathea (magrathea install writes this file; magrathea uninstall removes it).

daemon="` + bin + `"
daemon_flags="` + args + `"
daemon_logger="daemon.info"

. /etc/rc.d/rc.subr

rc_bg=YES
rc_reload=NO

rc_cmd $1
`), nil
}

// rcHooks reports whether the rc.d script runs the local hooks (`service -hooks`).
func rcHooks(script []byte) bool {
	return bytes.Contains(script, []byte("service -hooks\""))
}

// rcStart enables the device service at the boot and starts it (again: a new binary or script).
func rcStart(goos string) [][]string { return rcStartOf(goos, rcName) }

// rcStartOf enables the service name at the boot and starts it.
func rcStartOf(goos, name string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"sysrc", name + "_enable=YES"}, {"service", name, "restart"}}
	}
	return [][]string{{"rcctl", "enable", name}, {"rcctl", "restart", name}}
}

// rcStop stops the device service and disables it.
func rcStop(goos string) [][]string { return rcStopOf(goos, rcName) }

// rcStopOf stops the service name and disables it.
func rcStopOf(goos, name string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"service", name, "onestop"}, {"sysrc", "-x", name + "_enable"}}
	}
	return [][]string{{"rcctl", "stop", name}, {"rcctl", "disable", name}}
}

// bsdUserAdd makes the group and the user _magrathea with the ID id.
func bsdUserAdd(goos string, id int) [][]string { return bsdUserAddOf(goos, bsdUser, id) }

// bsdUserAddOf makes the group and the user name with the ID id: no password, no shell, no home.
func bsdUserAddOf(goos, name string, id int) [][]string {
	n := strconv.Itoa(id)
	if goos == "freebsd" {
		return [][]string{{"pw", "groupadd", name, "-g", n},
			{"pw", "useradd", name, "-u", n, "-g", name, "-c", "Magrathea", "-d", "/nonexistent", "-s",
				"/usr/sbin/nologin"}}
	}
	return [][]string{{"groupadd", "-g", n, name},
		{"useradd", "-u", n, "-g", name, "-c", "Magrathea", "-d", "/var/empty", "-s", "/sbin/nologin", name}}
}

// bsdUserDel are the commands that remove the user and the group _magrathea (in this order).
func bsdUserDel(goos string) [][]string { return bsdUserDelOf(goos, bsdUser) }

// bsdUserDelOf are the commands that remove the user and the group name (in this order).
func bsdUserDelOf(goos, name string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"pw", "userdel", name}, {"pw", "groupdel", name}}
	}
	return [][]string{{"userdel", name}, {"groupdel", name}}
}

// bsdGroupMember adds the user to the group (a supplementary group).
func bsdGroupMember(goos, group, user string) []string {
	if goos == "freebsd" {
		return []string{"pw", "groupmod", group, "-m", user}
	}
	return []string{"usermod", "-G", group, user}
}

// asServerUser runs the rest of the line as _magrathea_server (with its group): chroot -u to / of OpenBSD and FreeBSD
// (no shell: the user has none, and su of the two systems differs). FreeBSD: -G, else chroot keeps the groups of root
// (wheel, operator; S-368).
func asServerUser(goos string) string {
	if goos == "freebsd" {
		return "chroot -u " + bsdServerUser + " -g " + bsdServerUser + " -G " + bsdServerUser + " /"
	}
	return "chroot -u " + bsdServerUser + " /"
}

// serverInitScript is magrathea-server-init of OpenBSD and FreeBSD (contrib/bin/magrathea-server-init of Linux with
// the paths and the users of the BSDs): server init as _magrathea_server; the offline root key goes to the path of
// -root-key (root, 0600).
func serverInitScript(goos, binDir string) []byte {
	p := bsdServerPaths
	return []byte(`#!/bin/sh
# Make a network with this server node as the user ` + bsdServerUser + `, with the paths of magrathea service -server
# (magrathea install -server writes this file). server init can not write the offline root key to a place of root: it
# writes the key into a temporary directory; this script then moves it to the path of -root-key (root, 0600). The
# requests of a detached root (-root-pub) go into the temporary directory; put the signature file there too.
set -e
install -d -o ` + bsdServerUser + ` -g ` + bsdServerUser + ` -m 0750 ` + p.serverDir + `
tmp=$(mktemp -d)
chown ` + bsdServerUser + ` "$tmp"
key='' next='' haskey=''
for a do
  shift
  if [ -n "$next" ]; then
    key=$a next=''
    set -- "$@" "$tmp/root.key"
    continue
  fi
  case $a in
  -root-key | --root-key) next=1 haskey=1 ;;
  -root-key=* | --root-key=*) key=${a#*=} haskey=1 a="-root-key=$tmp/root.key" ;;
  esac
  set -- "$@" "$a"
done
# An empty -root-key (for example an unset variable): server init would write the key, and the script removed it.
if [ -n "$haskey" ] && [ -z "$key" ]; then
  echo "magrathea-server-init: -root-key needs a path" >&2
  rm -rf "$tmp"
  exit 2
fi
if [ -n "$key" ] && { [ -e "$key" ] || [ ! -d "$(dirname -- "$key")" ]; }; then
  echo "magrathea-server-init: $key exists, or its directory does not exist" >&2
  rm -rf "$tmp"
  exit 1
fi
rc=0
HOME=` + p.serverDir + ` ` + asServerUser(goos) + ` ` + filepath.Join(binDir, "magrathea") + ` server init -dir ` + p.serverDir + ` \
  -api-port 4242 -nebula-port 4242 \
  -nebula-socket ` + p.nebulaSocket() + ` -nebula-socket-group ` + bsdServerUser + ` \
  -root-request-dir "$tmp" "$@" || rc=$?
if [ "$rc" = 0 ] && [ -n "$key" ]; then
  if ! install -m 0600 -o root -g wheel "$tmp/root.key" "$key"; then
    echo "magrathea-server-init: the offline root key is in $tmp/root.key: move it now" >&2
    exit 1
  fi
fi
rm -rf "$tmp"
exit "$rc"
`)
}

// serverJoinScript is magrathea-server-join of OpenBSD and FreeBSD (contrib/bin/magrathea-server-join of Linux with
// the paths and the users of the BSDs).
func serverJoinScript(goos, binDir string) []byte {
	p := bsdServerPaths
	as := "HOME=" + p.serverDir + " " + asServerUser(goos) + " " + filepath.Join(binDir, "magrathea")
	return []byte(`#!/bin/sh
# Add this host as a server node to a network, as the user ` + bsdServerUser + `, with the paths of magrathea service
# -server (magrathea install -server writes this file). "magrathea-server-join prepare -name <name> -endpoint <host>"
# makes the keys and the request (` + p.serverDir + `/join-request.mgnode); after "magrathea admin node add",
# "magrathea-server-join complete -fingerprint <hex> https://<node>:4242" completes the node, and the service starts it.
set -e
dir=` + p.serverDir + `
case "$1" in
prepare)
  shift
  install -d -o ` + bsdServerUser + ` -g ` + bsdServerUser + ` -m 0750 "$dir"
  exec env ` + as + ` server prepare-join -dir "$dir" \
    -api-port 4242 -nebula-port 4242 -out "$dir/join-request.mgnode" \
    -nebula-socket ` + p.nebulaSocket() + ` -nebula-socket-group ` + bsdServerUser + ` "$@"
  ;;
complete)
  shift
  exec env ` + as + ` server join -dir "$dir" "$@"
  ;;
*)
  echo "usage: magrathea-server-join prepare -name <name> -endpoint <host> | complete -fingerprint <hex> https://<node>:4242" >&2
  exit 2
  ;;
esac
`)
}

// etcIDs are the IDs of the users of passwd and of the groups of group (the third field of each line).
func etcIDs(passwd, group []byte) []int {
	var ids []int
	for _, line := range strings.Split(string(passwd)+"\n"+string(group), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || strings.HasPrefix(line, "#") {
			continue
		}
		if id, err := strconv.Atoi(f[2]); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

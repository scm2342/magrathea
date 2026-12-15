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

// rcScriptPath is the rc.d script: OpenBSD has the scripts of the packages in /etc/rc.d, FreeBSD in
// /usr/local/etc/rc.d.
func rcScriptPath(goos string) string {
	if goos == "freebsd" {
		return "/usr/local/etc/rc.d/" + rcName
	}
	return "/etc/rc.d/" + rcName
}

// rcSafeDir is a folder that the rc.d script can have without quotes.
var rcSafeDir = regexp.MustCompile(`^/[A-Za-z0-9/._+-]*$`)

// rcScript is the rc.d script that runs binDir/magrathea service (-hooks: also the local hooks). OpenBSD: rc.subr
// starts the service in the background (it does not fork), and its early output goes to syslog. FreeBSD: daemon(8)
// starts it again after a stop (as KeepAlive of launchd), sends its early output to syslog, and closes the output
// of the caller (-f: else rc.d and magrathea install wait for its end). The service writes its own log (serviceLog).
func rcScript(goos, binDir string, hooks bool) ([]byte, error) {
	if !rcSafeDir.MatchString(binDir) {
		return nil, fmt.Errorf("-bin-dir %q: only an absolute folder with the characters A-Z a-z 0-9 / . _ + -", binDir)
	}
	bin := filepath.Join(binDir, "magrathea")
	args := "service"
	if hooks {
		args += " -hooks"
	}
	if goos == "freebsd" {
		return []byte(`#!/bin/sh
#
# The service of Magrathea (magrathea install writes this file; magrathea uninstall removes it).
#
# PROVIDE: magrathea
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="magrathea"
rcvar="magrathea_enable"
load_rc_config $name
: ${magrathea_enable:="NO"}

pidfile="/var/run/magrathea.pid"
command="/usr/sbin/daemon"
command_args="-f -r -S -T magrathea -P ${pidfile} ` + bin + " " + args + `"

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

// rcStart enables the service at the boot and starts it (again: a new binary or script).
func rcStart(goos string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"sysrc", rcName + "_enable=YES"}, {"service", rcName, "restart"}}
	}
	return [][]string{{"rcctl", "enable", rcName}, {"rcctl", "restart", rcName}}
}

// rcStop stops the service and disables it.
func rcStop(goos string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"service", rcName, "onestop"}, {"sysrc", "-x", rcName + "_enable"}}
	}
	return [][]string{{"rcctl", "stop", rcName}, {"rcctl", "disable", rcName}}
}

// bsdUserAdd makes the group and the user _magrathea with the ID id: no password, no shell, no home.
func bsdUserAdd(goos string, id int) [][]string {
	n := strconv.Itoa(id)
	if goos == "freebsd" {
		return [][]string{{"pw", "groupadd", bsdUser, "-g", n},
			{"pw", "useradd", bsdUser, "-u", n, "-g", bsdUser, "-c", "Magrathea", "-d", "/nonexistent", "-s",
				"/usr/sbin/nologin"}}
	}
	return [][]string{{"groupadd", "-g", n, bsdUser},
		{"useradd", "-u", n, "-g", bsdUser, "-c", "Magrathea", "-d", "/var/empty", "-s", "/sbin/nologin", bsdUser}}
}

// bsdUserDel are the commands that remove the user and the group _magrathea (in this order).
func bsdUserDel(goos string) [][]string {
	if goos == "freebsd" {
		return [][]string{{"pw", "userdel", bsdUser}, {"pw", "groupdel", bsdUser}}
	}
	return [][]string{{"userdel", bsdUser}, {"groupdel", bsdUser}}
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

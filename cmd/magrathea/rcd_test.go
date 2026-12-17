package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestRCScript (plan 57 step d): the rc.d service of OpenBSD (rc.subr, rcctl) and of FreeBSD (daemon(8), sysrc) runs
// `magrathea service` from the folder of the binary; -hooks adds the local hooks, and install reads the choice back.
// A folder with a character that the shell reads is refused (the script has it without quotes).
func TestRCScript(t *testing.T) {
	skipOnWindows(t, "the rc.d scripts of OpenBSD and FreeBSD")
	for _, tc := range []struct {
		goos, path string
		want       []string
	}{
		{"openbsd", "/etc/rc.d/magrathea", []string{"#!/bin/ksh\n", `daemon="/usr/local/sbin/magrathea"`,
			`daemon_flags="service"`, ". /etc/rc.d/rc.subr", "rc_bg=YES", "rc_reload=NO", `daemon_logger="daemon.info"`,
			"rc_cmd $1"}},
		{"freebsd", "/usr/local/etc/rc.d/magrathea", []string{"#!/bin/sh\n", "# PROVIDE: magrathea",
			"# REQUIRE: NETWORKING", "# KEYWORD: shutdown", ". /etc/rc.subr", `name="magrathea"`,
			`rcvar="magrathea_enable"`, "load_rc_config $name", `pidfile="/var/run/magrathea.pid"`,
			`command="/usr/sbin/daemon"`, `command_args="-f -r -S -T magrathea -P ${pidfile} /usr/local/sbin/magrathea service"`,
			`run_rc_command "$1"`}},
	} {
		if got := rcScriptPath(tc.goos); got != tc.path {
			t.Errorf("%s: the path %s", tc.goos, got)
		}
		b, err := rcScript(tc.goos, "/usr/local/sbin", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range tc.want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s: no %q in\n%s", tc.goos, w, b)
			}
		}
		if !strings.HasPrefix(string(b), "#!") || rcHooks(b) {
			t.Errorf("%s: without hooks:\n%s", tc.goos, b)
		}
		h, err := rcScript(tc.goos, "/usr/local/sbin", true)
		want := `daemon_flags="service -hooks"`
		if tc.goos == "freebsd" {
			want = "/usr/local/sbin/magrathea service -hooks\""
		}
		if err != nil || !strings.Contains(string(h), want) || !rcHooks(h) {
			t.Errorf("%s: with hooks (%v):\n%s", tc.goos, err, h)
		}
		for _, bad := range []string{"/opt/a b", "/opt/$(x)", `/opt/"`, "/opt/a;b", "opt"} {
			if _, err := rcScript(tc.goos, bad, false); err == nil {
				t.Errorf("%s: accepted the folder %q", tc.goos, bad)
			}
		}
	}
}

// TestRCCommands (plan 57 step d): the commands that enable, start, stop and disable the service, and that make and
// remove the user and the group _magrathea with a free ID of the system range.
func TestRCCommands(t *testing.T) {
	join := func(c [][]string) string {
		var s []string
		for _, a := range c {
			s = append(s, strings.Join(a, " "))
		}
		return strings.Join(s, "; ")
	}
	for _, tc := range []struct{ goos, start, stop, user, deluser string }{
		{"openbsd", "rcctl enable magrathea; rcctl restart magrathea", "rcctl stop magrathea; rcctl disable magrathea",
			"groupadd -g 301 _magrathea; useradd -u 301 -g _magrathea -c Magrathea -d /var/empty -s /sbin/nologin _magrathea",
			"userdel _magrathea; groupdel _magrathea"},
		{"freebsd", "sysrc magrathea_enable=YES; service magrathea restart",
			"service magrathea onestop; sysrc -x magrathea_enable",
			"pw groupadd _magrathea -g 301; pw useradd _magrathea -u 301 -g _magrathea -c Magrathea -d /nonexistent -s /usr/sbin/nologin",
			"pw userdel _magrathea; pw groupdel _magrathea"},
	} {
		if got := join(rcStart(tc.goos)); got != tc.start {
			t.Errorf("%s: start %q", tc.goos, got)
		}
		if got := join(rcStop(tc.goos)); got != tc.stop {
			t.Errorf("%s: stop %q", tc.goos, got)
		}
		if got := join(bsdUserAdd(tc.goos, 301)); got != tc.user {
			t.Errorf("%s: the user %q", tc.goos, got)
		}
		if got := join(bsdUserDel(tc.goos)); got != tc.deluser {
			t.Errorf("%s: remove the user %q", tc.goos, got)
		}
	}
	passwd := "root:*:0:0::0:0:Charlie &:/root:/bin/ksh\n_x:*:300:300::0:0:X:/var/empty:/sbin/nologin\n# a comment\n"
	group := "wheel:*:0:root\n_y:*:301:\nbad\n"
	ids := etcIDs([]byte(passwd), []byte(group))
	if id, err := freeSystemID(ids, bsdServerUser); err != nil || id != 302 {
		t.Errorf("the free ID: %d %v (IDs %v)", id, err, ids)
	}
}

// TestRCServer (plan 57 step i): the rc.d service magrathea_server runs `magrathea service -server`; the users of the
// signer and of the server (the server in the group of the signer: its socket); the scripts magrathea-server-init
// and magrathea-server-join run the commands as _magrathea_server (chroot -u to /) with the paths of the BSDs.
func TestRCServer(t *testing.T) {
	skipOnWindows(t, "the rc.d scripts of OpenBSD and FreeBSD")
	for _, goos := range []string{"openbsd", "freebsd"} {
		b, err := rcScriptOf(goos, "/usr/local/sbin", rcServerName, "service -server")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{`daemon_flags="service -server"`}
		path := "/etc/rc.d/magrathea_server"
		if goos == "freebsd" {
			want = []string{"# PROVIDE: magrathea_server", `rcvar="magrathea_server_enable"`,
				`: ${magrathea_server_enable:="NO"}`, `pidfile="/var/run/magrathea_server.pid"`,
				`command_args="-f -r -S -T magrathea_server -P ${pidfile} /usr/local/sbin/magrathea service -server"`}
			path = "/usr/local/etc/rc.d/magrathea_server"
		}
		for _, w := range want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s: no %q in\n%s", goos, w, b)
			}
		}
		if rcScriptPathOf(goos, rcServerName) != path {
			t.Errorf("%s: the path %s", goos, rcScriptPathOf(goos, rcServerName))
		}
		member := strings.Join(bsdGroupMember(goos, bsdSignerUser, bsdServerUser), " ")
		if (goos == "openbsd" && member != "usermod -G _magrathea_signer _magrathea_server") ||
			(goos == "freebsd" && member != "pw groupmod _magrathea_signer -m _magrathea_server") {
			t.Errorf("%s: the group member %q", goos, member)
		}
		as := "chroot -u _magrathea_server / /usr/local/sbin/magrathea"
		if goos == "freebsd" {
			as = "chroot -u _magrathea_server -g _magrathea_server -G _magrathea_server / /usr/local/sbin/magrathea" // S-368: the groups of the user, not of root
		}
		initScript := string(serverInitScript(goos, "/usr/local/sbin"))
		for _, w := range []string{"HOME=/var/db/magrathea-server " + as + " server init -dir /var/db/magrathea-server",
			"-nebula-socket /var/run/magrathea-server/nebula.sock -nebula-socket-group _magrathea_server",
			"install -d -o _magrathea_server -g _magrathea_server -m 0750 /var/db/magrathea-server",
			`install -m 0600 -o root -g wheel "$tmp/root.key" "$key"`} {
			if !strings.Contains(initScript, w) {
				t.Errorf("%s: no %q in\n%s", goos, w, initScript)
			}
		}
		joinScript := string(serverJoinScript(goos, "/usr/local/sbin"))
		for _, w := range []string{"exec env HOME=/var/db/magrathea-server " + as + " server prepare-join -dir \"$dir\"",
			"exec env HOME=/var/db/magrathea-server " + as + " server join -dir \"$dir\" \"$@\""} {
			if !strings.Contains(joinScript, w) {
				t.Errorf("%s: no %q in\n%s", goos, w, joinScript)
			}
		}
		for name, s := range map[string]string{"init": initScript, "join": joinScript} {
			if out, err := exec.Command("sh", "-n", "-c", s).CombinedOutput(); err != nil {
				t.Errorf("%s: the %s script: %v %s", goos, name, err, out)
			}
		}
	}
	if got := strings.Join(bsdUserAddOf("openbsd", bsdSignerUser, 302)[1], " "); got !=
		"useradd -u 302 -g _magrathea_signer -c Magrathea -d /var/empty -s /sbin/nologin _magrathea_signer" {
		t.Errorf("the signer user %q", got)
	}
}

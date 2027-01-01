package workloadrun

import (
	"bufio"
	"encoding/json"
	"io"

	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"golang.org/x/sys/unix"
)

// envHandler is the mode "env" of testHandler: the environment, then the open descriptors (fcntl, no /proc: the
// sandbox of an agent session can refuse it) and the privileges.
func envHandler() int {
	w := bufio.NewWriter(os.Stdout)
	for _, e := range os.Environ() {
		_, _ = w.WriteString("env " + e + "\n")
	}
	// The descriptors from 3 up that are a file, a pipe or a socket, or the descriptor that the command inherited
	// (WORKLOADRUN_INHERITED: its device and inode). The Go runtime of the handler opens its own descriptors (epoll,
	// eventfd): they have no file type.
	fds := []string{"0", "1", "2"}
	for fd := 3; fd < 1024; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			continue
		}
		id := itoa(int(st.Dev)) + ":" + itoa(int(st.Ino))
		if st.Mode&unix.S_IFMT != 0 || id == os.Getenv("WORKLOADRUN_INHERITED") {
			fds = append(fds, itoa(fd))
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	_ = unix.Capget(&hdr, &data[0])
	eff, prm := 0, 0
	if data[0].Effective != 0 || data[1].Effective != 0 {
		eff = 1
	}
	if data[0].Permitted != 0 || data[1].Permitted != 0 {
		prm = 1
	}
	_, _ = w.WriteString("fds " + strings.Join(fds, ",") + "\n")
	block := 1 // standard input and output are blocking (a shell can read them)
	for _, fd := range []uintptr{0, 1} {
		if fl, err := unix.FcntlInt(fd, unix.F_GETFL, 0); err != nil || fl&unix.O_NONBLOCK != 0 {
			block = 0
		}
	}
	_, _ = w.WriteString("priv " + privileges() + " capeff=" + itoa(eff) + " capprm=" + itoa(prm) + " block=" +
		itoa(block) + "\n")
	_ = w.Flush()
	return 0
}

// handlerEnv runs one connection with the identity id through a server with the environment env of the command and
// returns the output of the handler "env".
func handlerEnv(t *testing.T, id *serviceid.Identity, env []string, secrets []string) (string, *logBuffer) {
	t.Helper()
	_, tl, addr, logs := serve(t, "env", Config{Env: env, SecretPaths: secrets})
	tl.mu.Lock()
	tl.id = id
	tl.mu.Unlock()
	c := dial(t, addr)
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	out, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out), logs
}

// envOf returns the variables of the output of the handler "env".
func envOf(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if e, ok := strings.CutPrefix(l, "env "); ok {
			k, v, _ := strings.Cut(e, "=")
			m[k] = v
		}
	}
	return m
}

// TestHandlerEnvironment (plan 78 §4.4): the handler sees exactly the four variables of the identity, also when the
// command has MAGRATHEA_LOGIN=evil; the variables of systemd for the command and each variable with the path of a
// file of a secret are removed; a login with shell characters arrives unchanged; a caller of the kind unknown gives
// the four variables, with empty values for the login and the device.
func TestHandlerEnvironment(t *testing.T) {
	join := "/run/secret/teapot.mgjoin"
	env := []string{"MAGRATHEA_LOGIN=evil", "MAGRATHEA_OTHER=x", "CREDENTIALS_DIRECTORY=/run/credentials/teapot",
		"NOTIFY_SOCKET=/run/systemd/notify", "LISTEN_FDS=1", "LISTEN_PID=1", "LISTEN_FDNAMES=a", "WATCHDOG_USEC=1",
		"WATCHDOG_PID=1", "JOIN=" + join, "OPTS=-join-file " + join + " -port 80", "KEEP=yes",
		"WORKLOADRUN_HANDLER=env"}
	login := `al'ice"; $(touch /tmp/x) ` + "`id`"
	id := &serviceid.Identity{V: 1, Network: "ab12", Service: "teapot", Kind: serviceid.KindDevice,
		Device: "laptop", Login: login, Groups: []string{"staff"}}
	out, _ := handlerEnv(t, id, env, []string{join, ""})
	got := envOf(out)
	var magrathea []string
	for k := range got {
		if strings.HasPrefix(k, "MAGRATHEA_") {
			magrathea = append(magrathea, k)
		}
	}
	slices.Sort(magrathea)
	if want := []string{"MAGRATHEA_DEVICE", "MAGRATHEA_IDENTITY", "MAGRATHEA_KIND", "MAGRATHEA_LOGIN"}; !slices.Equal(
		magrathea, want) {
		t.Errorf("the variables MAGRATHEA_: %v", magrathea)
	}
	if got["MAGRATHEA_LOGIN"] != login || got["MAGRATHEA_KIND"] != "device" || got["MAGRATHEA_DEVICE"] != "laptop" ||
		got["MAGRATHEA_IDENTITY"] != string(embed.IdentityJSON(id)) {
		t.Errorf("the identity: %q", got)
	}
	var parsed serviceid.Identity
	if err := json.Unmarshal([]byte(got["MAGRATHEA_IDENTITY"]), &parsed); err != nil || parsed.Login != login {
		t.Errorf("MAGRATHEA_IDENTITY: %v %+v", err, parsed)
	}
	for _, k := range []string{"CREDENTIALS_DIRECTORY", "NOTIFY_SOCKET", "LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES",
		"WATCHDOG_USEC", "WATCHDOG_PID", "JOIN", "OPTS"} {
		if _, ok := got[k]; ok {
			t.Errorf("the handler sees %s", k)
		}
	}
	if got["KEEP"] != "yes" {
		t.Errorf("a variable of the command is missing: %q", got)
	}
	if strings.Contains(out, join) {
		t.Error("the output has the path of the join file")
	}

	out, _ = handlerEnv(t, nil, env, nil)
	got = envOf(out)
	for k, want := range map[string]string{"MAGRATHEA_KIND": "unknown", "MAGRATHEA_LOGIN": "", "MAGRATHEA_DEVICE": "",
		"MAGRATHEA_IDENTITY": `{"v":1,"network":"","service":"","kind":"unknown"}`} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("a caller of the kind unknown: %s=%q (set %v)", k, v, ok)
		}
	}
	node := &serviceid.Identity{V: 1, Network: "ab12", Service: "teapot", Kind: serviceid.KindNode, Node: "lh1"}
	got = envOf(func() string { o, _ := handlerEnv(t, node, env, nil); return o }())
	if got["MAGRATHEA_KIND"] != "node" || got["MAGRATHEA_LOGIN"] != "" || got["MAGRATHEA_DEVICE"] != "" {
		t.Errorf("a node: %q", got)
	}
}

// TestHandlerEnvironmentLimit (plan 78 §4.4): an identity over 64 KiB closes the connection without a handler, with
// a line at the level warn.
func TestHandlerEnvironmentLimit(t *testing.T) {
	var groups []string
	for i := 0; i < 8000; i++ {
		groups = append(groups, "group-"+itoa(i))
	}
	id := &serviceid.Identity{V: 1, Network: "ab12", Service: "teapot", Kind: serviceid.KindDevice, Device: "laptop",
		Login: "alice", Groups: groups}
	out, logs := handlerEnv(t, id, []string{"WORKLOADRUN_HANDLER=env"}, nil)
	if out != "" {
		t.Errorf("a handler ran: %.100s", out)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "64 KiB") {
		t.Errorf("the log: %s", logs)
	}
}

// TestHandlerDescriptorsAndPrivileges (plan 78 §4.4): after Harden, the handler has only the descriptors 0, 1 and 2
// of the command, also when the command inherited a descriptor without FD_CLOEXEC; its capabilities are 0 and
// no_new_privs is set.
// The command is a child process (the test binary): Harden changes the process.
func TestHandlerDescriptorsAndPrivileges(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHandlerCommandChild$", "-test.v")
	cmd.Env = append(os.Environ(), "WORKLOADRUN_TEST_COMMAND=1")
	cmd.ExtraFiles = []*os.File{r} // fd 3 of the command, without FD_CLOEXEC
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "fds 0,1,2\n") {
		t.Errorf("the descriptors of the handler:\n%s", out)
	}
	if !strings.Contains(string(out), "priv dumpable=1 nnp=1 capinh=0 capamb=0 capeff=0 capprm=0 block=1\n") {
		t.Errorf("the privileges of the handler:\n%s", out)
	}
}

// TestHandlerCommandChild is the command of TestHandlerDescriptorsAndPrivileges: Harden, then one connection to the
// handler "env"; its output goes to standard output.
func TestHandlerCommandChild(t *testing.T) {
	if os.Getenv("WORKLOADRUN_TEST_COMMAND") == "" {
		t.Skip("only the child of TestHandlerDescriptorsAndPrivileges")
	}
	var st unix.Stat_t
	if err := unix.Fstat(3, &st); err != nil {
		t.Fatal(err)
	}
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	out, _ := handlerEnv(t, nil, []string{"WORKLOADRUN_HANDLER=env",
		"WORKLOADRUN_INHERITED=" + itoa(int(st.Dev)) + ":" + itoa(int(st.Ino))}, nil)
	os.Stdout.WriteString(out)
}

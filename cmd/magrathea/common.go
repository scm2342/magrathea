package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"github.com/scm2342/magrathea/internal/onboard"
	"github.com/scm2342/magrathea/internal/privfile"
	"github.com/scm2342/magrathea/internal/syscmd"
	"github.com/scm2342/magrathea/internal/textsafe"
	"html"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// The texts of the flags -dir and -socket of the frontends: one text for each meaning.
const (
	// dirHelp is -dir of a frontend: the state directory of the agent of this device.
	dirHelp = "state `dir`ectory of the agent of this device"
	// socketHelpUp is -socket of a command that uses frontendSocket.
	socketHelpUp = "agent socket `file` (default: the agent of magrathea up, else " + defaultSocket + ")"
	// agentSocketHelp is -socket of a command that runs the agent: the socket that it makes.
	agentSocketHelp = "agent socket `file` for local frontends (empty: none)"
	// agentDirHelp is -dir of a command that runs the agent.
	agentDirHelp = "state `dir`ectory of the agent"
)

// timeLayout is the format of a time in the human output of all commands: the local time, without seconds.
const timeLayout = "2006-01-02 15:04"

// localTime prints t in the human output: the local time, without seconds.
func localTime(t time.Time) string { return t.Local().Format(timeLayout) }

// validFor is the rest of the validity of a certificate: remaining, or "expired" (as the TUI and the web GUI).
func validFor(d time.Duration) string {
	if d < 0 {
		return "expired"
	}
	return remaining(d)
}

// remaining prints a remaining time or an age in the human output: 45 min, 31 h, 79 days (rounded down).
func remaining(d time.Duration) string {
	switch {
	case d < 0:
		return "0 min"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d/time.Hour))
	default:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	}
}

// isYes reports whether the answer to a question with [y/N] is yes: y or yes, in any case. A severe action asks
// for "Type yes" or a name instead, and compares exactly.
func isYes(line string) bool {
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// The helpers of the commands of both builds (the full build and magrathea-agent; plan 41 §2.5).

func osUserName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// openClient returns a client for the device: through the agent socket, or (if this user can read the device key,
// that is the agent user) directly with the key in dir. It loads the session of this operating-system user.
// upSocket returns the agent socket of a running `magrathea up` with the state directory dir, or "".
func upSocket(dir string) string {
	if _, ok := alive(filepath.Join(dir, "run", "up.pid")); !ok {
		return ""
	}
	p := filepath.Join(dir, "run", "agent.sock")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// frontendSocket is the agent socket of a frontend that needs the running agent (exit, settings): the flag, else
// the agent of `magrathea up` of this user, else the agent of the systemd installation.
func frontendSocket(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if s := upSocket(clientDefaultDir()); s != "" {
		return s
	}
	return clientSocket
}

// clientSocket and clientAgentDir are the agent of the host for the frontends (defaultSocket, defaultAgentDir).
// TestMain sets them to paths that do not exist: a test never uses the agent of the host that runs it.
var (
	clientSocket   = defaultSocket
	clientAgentDir = defaultAgentDir
)

// openBrowser opens the link in the browser of the user. The link (with the secret) is not in the arguments of a
// process, where other local users can read it (F41 of the security review): the browser opens a file of mode 0600
// in a new directory of mode 0700, and the file sends the browser to the link. The file goes after 60 seconds (the
// validity of the secret).
func openBrowser(u string) error {
	if !onboard.SafeLink(u) { // S-324: a link of the IdP or of a server node; only https (or http to this host)
		return fmt.Errorf("not a safe link (only https): %s", textsafe.Clean(u))
	}
	if err := browserAllowed(); err != nil { // S-401: no browser of an elevated process on Windows
		return err
	}
	file, err := linkFile(u)
	if err != nil {
		return err
	}
	time.AfterFunc(70*time.Second, func() { _ = os.RemoveAll(filepath.Dir(file)) })
	if err := openFile(file); err != nil {
		_ = os.RemoveAll(filepath.Dir(file))
		return err
	}
	return nil
}

// linkFile writes the page that sends the browser to u: in $XDG_RUNTIME_DIR if it is set (a directory of the user),
// else in the temporary directory.
func linkFile(u string) (string, error) {
	dir, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), "magrathea-gui-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	if err := privfile.Restrict(dir); err != nil { // S-386: the mode is no protection on Windows
		_ = os.RemoveAll(dir)
		return "", err
	}
	e := html.EscapeString(u)
	page := `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + e +
		`"><title>Magrathea</title><a href="` + e + `">Open the Magrathea GUI</a>` + "\n"
	file := filepath.Join(dir, "gui.html")
	if err := os.WriteFile(file, []byte(page), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return file, nil
}

// makeCredential makes dir/file when it does not exist: 32 random bytes, encrypted by systemd-creds with the name name
// (TPM2 and the host key when the host has a TPM, else the host key).
func makeCredential(dir, name, file, withKey string) error {
	cred := filepath.Join(dir, file)
	if fi, err := os.Lstat(cred); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	cmd, err := syscmd.Command(context.Background(), "systemd-creds", credentialArgs(name, withKey)...)
	if err != nil {
		return err
	}
	cmd.Stdin = bytes.NewReader(key)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("systemd-creds encrypt: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return writeNoFollow(dir, file, out, 0o600)
}

// credentialArgs are the arguments of systemd-creds encrypt. A seal with the TPM gets --tpm2-pcrs= (no PCR) explicitly
// (SR-2026-12-26b, S-580): an older systemd binds a credential to PCR 7 (the Secure Boot state) by default, and then an
// update of the Secure Boot databases makes it unreadable; the docs say that the seal has no condition on the boot
// state.
func credentialArgs(name, withKey string) []string {
	args := []string{"encrypt", "--name=" + name}
	if withKey != "" {
		args = append(args, "--with-key="+withKey)
	}
	if strings.Contains(withKey, "tpm2") {
		args = append(args, "--tpm2-pcrs=")
	}
	return append(args, "-", "-")
}

// writeNoFollow writes the file name in dir as a new file and renames it into place (S-55): root writes into the
// data directory of a service user, and a link at the name must not make it write to the target of the link.
func writeNoFollow(dir, name string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// argKind is the completion of a value or a positional argument.
type argKind int

const (
	argNone argKind = iota
	argFile
	argDir
)

// sessionFile is the file of the session of this operating-system user (plans/13): $MAGRATHEA_SESSION_FILE, else
// <user cache directory>/magrathea/session.pb. The session is bound to the device and the user; another local
// user can not use it.
func sessionFile() (string, error) {
	if f := os.Getenv("MAGRATHEA_SESSION_FILE"); f != "" {
		return f, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no session file: %w (set MAGRATHEA_SESSION_FILE)", err)
	}
	return filepath.Join(dir, "magrathea", "session.pb"), nil
}

// oneByte reads one byte at a time, without a buffer: the rest of stdin stays for the confirmation of the join.
type oneByte struct{ r io.Reader }

func (o oneByte) ReadByte() (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(o.r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// upHomeOfCaller returns the home directory of the user that called sudo (empty: none).
func upHomeOfCaller() string {
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return ""
	}
	u, err := user.Lookup(name)
	if err != nil {
		return ""
	}
	return u.HomeDir
}

// showLoginLink prints the link of the IdP (S-324: the text comes from the IdP).
func showLoginLink(w io.Writer, title, u string) {
	fmt.Fprintf(w, "%s\n  %s\n", title, textsafe.Clean(u))
}

// showDeviceCode prints the user code and the verification links of the device grant (S-324: from the IdP).
func showDeviceCode(w io.Writer, code, uri, complete string) {
	fmt.Fprintf(w, "On a device with a browser, open %s and type the code %s\n", textsafe.Clean(uri), textsafe.Clean(code))
	if complete != "" {
		fmt.Fprintf(w, "  (or open %s)\n", textsafe.Clean(complete))
	}
	fmt.Fprintln(w, "Compare the code with the code at the IdP. Waiting...")
}

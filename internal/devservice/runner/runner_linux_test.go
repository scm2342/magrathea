package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestRestrict (R-06 of plan 61): after Restrict, the process (each thread) reads only below the permitted paths: not
// a key in another folder, also not in a new goroutine. It runs in a child process: Landlock can not be undone.
func TestRestrict(t *testing.T) {
	if dir := os.Getenv("MAGRATHEA_LANDLOCK_CHILD"); dir != "" {
		err := Restrict([]string{filepath.Join(dir, "open")}, nil)
		if errors.Is(err, ErrNoLandlock) {
			os.Exit(3)
		} else if err != nil {
			t.Fatal(err)
		}
		if _, err := os.ReadFile(filepath.Join(dir, "open", "a")); err != nil {
			t.Fatalf("a permitted file: %v", err)
		}
		res := make(chan error)
		go func() { _, err := os.ReadFile(filepath.Join(dir, "closed", "key")); res <- err }()
		if err := <-res; err == nil {
			t.Fatal("a file outside the permitted paths was read")
		}
		if err := os.WriteFile(filepath.Join(dir, "open", "b"), nil, 0o600); err == nil {
			t.Fatal("a write below a path for reads")
		}
		return
	}
	dir := t.TempDir()
	for _, f := range []string{"open/a", "closed/key"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700)
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRestrict$", "-test.v")
	cmd.Env = append(os.Environ(), "MAGRATHEA_LANDLOCK_CHILD="+dir)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 3 {
		t.Skip("the kernel has no Landlock")
	}
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("the child: %v\n%s", err, out)
	}
}

// TestInput (plan 61 §5, §8): the supervisor makes the input of a process from the run file, the certificate and the
// CA bundle of the generation and the encrypted key; the hash of the files changes with the certificate.
func TestInput(t *testing.T) {
	gen, keysDir := t.TempDir(), t.TempDir()
	ca, err := pki.NewCA("test", 48*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.Cert.MarshalPEM()
	ks, _ := keystore.New(keysDir, bytes.Repeat([]byte{7}, 32))
	keys := &devservice.Keys{Dir: keysDir, Store: ks}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	pub, err := keys.Public(id)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: "gitlab.web1.home.internal", PublicKey: pub, Lifetime: time.Hour,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.41/16")}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := c.MarshalPEM()
	run, _ := json.Marshal(devservice.RunFile{IdentityID: id, Name: "gitlab", CertName: "gitlab.web1.home.internal",
		Ports: []devservice.Port{{Port: 443, Backend: "127.0.0.1:8443"}}, NebulaConfig: []byte(nodeYAML)})
	for f, b := range map[string][]byte{id + devservice.RunExt: run, id + devservice.CertExt: crt, "ca.crt": caPEM} {
		if err := os.WriteFile(filepath.Join(gen, f), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if ids := serviceIDs(gen, time.Now()); !ids[id] || len(ids) != 1 {
		t.Fatalf("services %v", ids)
	}
	in, err := input(gen, id, keys)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := keys.Read(id)
	if !strings.Contains(in.YAML, strings.Split(string(key), "\n")[1]) || strings.Contains(in.YAML, "local_api") ||
		len(in.Ports) != 1 || in.Ports[0].Backend != "127.0.0.1:8443" || len(in.Lighthouses) != 1 {
		t.Errorf("input %+v", in)
	}
	other, _ := keystore.New(keysDir, bytes.Repeat([]byte{8}, 32))
	if _, err := input(gen, id, &devservice.Keys{Dir: keysDir, Store: other}); err == nil {
		t.Error("the key opens with another wrapping key")
	}
	s1, err := filesSum(gen, id)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(gen, id+devservice.CertExt), append(crt, '\n'), 0o640)
	if s2, _ := filesSum(gen, id); s1 == s2 {
		t.Error("the hash does not change with the certificate")
	}
	if !disconnected(filepath.Join(gen, "missing", "..", "x")) && disconnected(gen) {
		t.Error("disconnected without the file")
	}
	_ = os.WriteFile(filepath.Join(gen, "disconnected"), nil, 0o600)
	if !disconnected(gen) {
		t.Error("not disconnected with the file")
	}
}

// nodeYAML is the Nebula configuration of an identity from the node (a device configuration).
const nodeYAML = `pki:
  disconnect_invalid: true
static_host_map:
  10.87.0.1:
    - vpn.example.com:4242
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - 10.87.0.1
listen:
  host: '[::]'
  port: 0
firewall:
  outbound: []
  inbound:
    - port: "443"
      proto: tcp
      group: share-git
`

// TestServiceIDsEnd (S-444, SR-2026-12-19): at the end of a service, the supervisor stops its proxy also without a new
// generation (plan 61 §9: also without a server node).
func TestServiceIDsEnd(t *testing.T) {
	dir := t.TempDir()
	now := time.UnixMilli(1_000_000_000)
	write := func(id string, end int64) {
		r := devservice.RunFile{IdentityID: id, Name: "x", CertName: "x.h.home.internal", EndMs: end,
			Ports: []devservice.Port{{Port: 443, Backend: "127.0.0.1:443"}}, NebulaConfig: []byte("{}")}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+devservice.RunExt), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	const live, ended, forever = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ", "dsi_01MA6VZFE0X4GD7MFFQVERK5F0",
		"dsi_01MA6VZFE0X4GD7MFFQVERK5F1"
	write(live, now.UnixMilli()+1)
	write(ended, now.UnixMilli())
	write(forever, 0)
	ids := serviceIDs(dir, now)
	if !ids[live] || ids[ended] || !ids[forever] || len(ids) != 2 {
		t.Errorf("the services at %v: %v", now, ids)
	}
}

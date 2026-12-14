//go:build !magrathea_agent && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/backup"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestBackupVerifyCommand (plan 44 §3.7): magrathea backup verify checks the header without the age key; a changed
// byte, another network and a file of format 1 fail; with -identity it decrypts the file too (the checkpoint of this
// test is not a real one: the content check fails with its reason).
func TestBackupVerifyCommand(t *testing.T) {
	key, _, _ := sign.GenerateEd25519()
	m := &signv1.Manifest{VersionFormat: 1, NetworkId: "net_1", Nodes: []*signv1.ManifestNode{{Id: "nod_a", Name: "n1",
		ApiPubkey: key.Public().Key, Role: signv1.ManifestNode_ROLE_VOTER}}}
	body, _ := manifest.First(m)
	v1, _ := sign.Sign(sign.PurposeManifest, body, key)
	fp := manifest.Fingerprint(v1)
	hash := [32]byte{7}
	at, _ := attest.Sign(key, fp, "nod_a", 90, hash)
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	b := &backupv1.Backup{Version: 1, NetworkFingerprint: fp, NodeId: "nod_a", CreatedMs: 1_800_000_000_000,
		CheckpointIndex: 90, StateHash: hash[:], LastIndex: 95, Snapshot: []byte("x"), Attestations: []*signv1.Signed{at}}
	file, err := backup.Seal(b, []string{id.Recipient().String()}, &backupv1.FileHeader{Revision: 812,
		Manifests: []*signv1.Signed{v1}}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.mgbackup", file)
	changed := bytes.Clone(file)
	changed[len(changed)-1] ^= 1
	bad := write("bad.mgbackup", changed)
	old, _ := backup.Encrypt(b, []string{id.Recipient().String()})
	v1file := write("old.age", old)
	var keyText bytes.Buffer
	keyText.WriteString(id.String() + "\n")
	idFile := write("key.txt", keyText.Bytes())
	hexFP := hex.EncodeToString(fp)
	other := strings.Repeat("ab", 32)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-fingerprint", hexFP, good}, 0, "revision 812, the entries up to 95 (checkpoint 90), 1 of 1 voters attested"},
		{[]string{"-fingerprint", hexFP, bad}, 1, "differ from the header"},
		{[]string{"-fingerprint", other, good}, 1, "another network"},
		{[]string{"-fingerprint", hexFP, v1file}, 1, "format 1"},
		{[]string{"-fingerprint", "xyz", good}, 1, "64 hex digits"},
		{[]string{good}, 2, "usage"},
		{[]string{"-fingerprint", hexFP, "-identity", idFile, good}, 1, "not a snapshot"},
	} {
		var out, errb bytes.Buffer
		code := run(append([]string{"backup", "verify"}, c.args...), &out, &errb)
		if code != c.code || !strings.Contains(out.String()+errb.String(), c.want) {
			t.Errorf("%v: exit %d, %s%s; want %d, %q", c.args, code, out.String(), errb.String(), c.code, c.want)
		}
	}
}

// TestBackupTargetSetFlags (found by the VM test backup-targets): the flags of admin backup target set follow the
// name, as the usage shows them; the flag parser stops at the name.
func TestBackupTargetSetFlags(t *testing.T) {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	adminBackupTargetSet("backup", "set")(fs, nil, cmdIO{})
	if err := fs.Parse([]string{"spool", "-kind", "spool", "-no-check"}); err != nil {
		t.Fatal(err)
	}
	name, err := nameThenFlags(fs)
	if err != nil || name != "spool" || fs.Lookup("kind").Value.String() != "spool" || fs.Lookup("no-check").Value.String() != "true" {
		t.Fatalf("name %q, kind %q, %v", name, fs.Lookup("kind").Value, err)
	}
}

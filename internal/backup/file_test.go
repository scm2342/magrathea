package backup

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// fileNet is a network of the test: version 1 of the manifest with voters (signed by them), and its fingerprint.
type fileNet struct {
	v1          *signv1.Signed
	fingerprint []byte
	keys        []sign.Signer
	ids         []string
}

func newFileNet(t testing.TB, voters int) *fileNet {
	t.Helper()
	n := &fileNet{}
	m := &signv1.Manifest{VersionFormat: 1, NetworkId: "net_1"}
	for i := range voters {
		k, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		id := "nod_" + string(rune('a'+i))
		n.keys, n.ids = append(n.keys, k), append(n.ids, id)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Name: "n" + string(rune('1'+i)), ApiPubkey: k.Public().Key,
			Role: signv1.ManifestNode_ROLE_VOTER})
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	if n.v1, err = sign.Sign(sign.PurposeManifest, body, n.keys...); err != nil {
		t.Fatal(err)
	}
	n.fingerprint = manifest.Fingerprint(n.v1)
	return n
}

// file returns a sealed file of node i with the attestations of the voters in attesters.
func (n *fileNet) file(t testing.TB, i int, recipient string, attesters ...int) []byte {
	t.Helper()
	hash := [32]byte{7}
	b := &backupv1.Backup{Version: 1, NetworkFingerprint: n.fingerprint, NodeId: n.ids[i], CreatedMs: 1_800_000_000_000,
		CheckpointIndex: 90, StateHash: hash[:], LastIndex: 95, Snapshot: []byte("snapshot")}
	for _, a := range attesters {
		s, err := attest.Sign(n.keys[a], n.fingerprint, n.ids[a], 90, hash)
		if err != nil {
			t.Fatal(err)
		}
		b.Attestations = append(b.Attestations, s)
	}
	f, err := Seal(b, []string{recipient}, &backupv1.FileHeader{Revision: 812, Manifests: []*signv1.Signed{n.v1}}, n.keys[i])
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestFileHeader (plan 44 §3.7): the header of a file of format 2 is checked without the age key: the chain from
// the fingerprint, the signature of a node of the chain, the hash of the age data, and a majority of attestations.
// Open checks the header against the content. Format 1 (only the age data) still opens.
func TestFileHeader(t *testing.T) {
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	rcpt := id.Recipient().String()
	n := newFileNet(t, 3)
	good := n.file(t, 0, rcpt, 0, 1)
	h, err := VerifyFile(good, n.fingerprint)
	if err != nil || h.GetRevision() != 812 || h.NodeName != "n1" || h.Attested != 2 || h.Voters != 3 {
		t.Fatalf("a good file: %+v %v", h, err)
	}
	if _, hh, err := Open(good, id); err != nil || hh.GetLastIndex() != 95 {
		t.Fatalf("open: %v %v", hh, err)
	}
	other := newFileNet(t, 1)
	for _, c := range []struct {
		name string
		file []byte
		fp   []byte
		want string
	}{
		{"a changed byte of the age data", flip(good, len(good)-1), n.fingerprint, "differ from the header"},
		{"a cut file", good[:len(good)-10], n.fingerprint, "differ from the header"},
		{"a changed byte of the header", flip(good, len(FileMagic)+40), n.fingerprint, ""},
		{"another network", good, other.fingerprint, "another network"},
		{"no majority", n.file(t, 0, rcpt, 0), n.fingerprint, "majority"},
		{"format 1", good[bytes.Index(good, []byte("age-encryption.org")):], n.fingerprint, "format 1"},
	} {
		if _, err := VerifyFile(c.file, c.fp); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// A node outside the chain signs the header.
	stranger, _, _ := sign.GenerateEd25519()
	signed, data, _ := Split(good)
	hdr := &backupv1.FileHeader{}
	_ = proto.Unmarshal(signed.GetBody(), hdr)
	hdr.NodeId = "nod_x"
	if _, err := VerifyFile(join(t, hdr, data, stranger), n.fingerprint); err == nil || !strings.Contains(err.Error(), "not in the manifest chain") {
		t.Errorf("a stranger: %v", err)
	}
	// A voter signs a header whose content differs (another state hash): Open refuses it.
	hdr.NodeId, hdr.LastIndex = n.ids[0], 96
	if _, _, err := Open(join(t, hdr, data, n.keys[0]), id); err == nil || !strings.Contains(err.Error(), "differs from the content") {
		t.Errorf("a header that differs from the content: %v", err)
	}
	// Format 1 still opens (the restore of an older backup).
	old, err := Encrypt(&backupv1.Backup{Version: 1, NodeId: "nod_a"}, []string{rcpt})
	if err != nil {
		t.Fatal(err)
	}
	if b, hh, err := Open(old, id); err != nil || hh != nil || b.GetNodeId() != "nod_a" {
		t.Fatalf("format 1: %v %v %v", b, hh, err)
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func join(t *testing.T, h *backupv1.FileHeader, data []byte, by sign.Signer) []byte {
	t.Helper()
	s, err := sign.SignMessage(sign.PurposeBackupFile, h, by)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := proto.Marshal(s)
	out := append([]byte(FileMagic), byte(len(raw)>>24), byte(len(raw)>>16), byte(len(raw)>>8), byte(len(raw)))
	return append(append(out, raw...), data...)
}

// FuzzBackupFileHeader (plan 44 §3.7): the parser of a backup file (Split, VerifyFile) never panics; only the file of
// the seed passes.
func FuzzBackupFileHeader(f *testing.F) {
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	n := newFileNet(f, 1)
	good := n.file(f, 0, id.Recipient().String(), 0)
	f.Add(good)
	f.Add([]byte(FileMagic))
	f.Add(append([]byte(FileMagic), 0, 0, 0, 5, 1, 2, 3))
	f.Add([]byte("age-encryption.org/v1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = Split(data)
		if h, err := VerifyFile(data, n.fingerprint); err == nil && !bytes.Equal(data, good) {
			t.Fatalf("a changed file passed: %+v", h)
		}
	})
}

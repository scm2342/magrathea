package backup

// The backup file of format 2 (release 0.37, plan 44 §3.7): a signed header before the age data, so that an admin and
// the second node check a file without the age key. Format 1 is the age data alone (release 0.14 to 0.36).

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"filippo.io/age"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// FileMagic is the first line of a backup file of format 2.
const FileMagic = "MGBACKUP2\n"

// maxHeader is the largest signed header (the manifest chain and the attestations).
const maxHeader = 16 << 20

// Seal encrypts b to the recipients and returns the file of format 2: h (the revision and the manifest chain set by
// the caller) gets the fields of b and of the age data, signed by the node key.
func Seal(b *backupv1.Backup, recipients []string, h *backupv1.FileHeader, node sign.Signer) ([]byte, error) {
	data, err := Encrypt(b, recipients)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	h.Version, h.NetworkFingerprint, h.NodeId, h.CreatedMs = 1, b.GetNetworkFingerprint(), b.GetNodeId(), b.GetCreatedMs()
	h.LastIndex, h.CheckpointIndex, h.StateHash, h.Attestations = b.GetLastIndex(), b.GetCheckpointIndex(), b.GetStateHash(),
		b.GetAttestations()
	h.DataSha256, h.DataSize, h.Recipients = sum[:], uint64(len(data)), recipients
	signed, err := sign.SignMessage(sign.PurposeBackupFile, h, node)
	if err != nil {
		return nil, err
	}
	raw, err := proto.Marshal(signed)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(FileMagic)+4+len(raw)+len(data))
	out = append(out, FileMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(raw)))
	out = append(out, raw...)
	return append(out, data...), nil
}

// Split returns the signed header and the age data of a file of format 2; a file of format 1 has no header (nil).
func Split(file []byte) (*signv1.Signed, []byte, error) {
	if !bytes.HasPrefix(file, []byte(FileMagic)) {
		return nil, file, nil
	}
	rest := file[len(FileMagic):]
	if len(rest) < 4 {
		return nil, nil, errors.New("backup: the file ends in the header")
	}
	n := binary.BigEndian.Uint32(rest)
	if n == 0 || n > maxHeader || uint64(n) > uint64(len(rest)-4) {
		return nil, nil, errors.New("backup: the length of the header")
	}
	s := &signv1.Signed{}
	if err := proto.Unmarshal(rest[4:4+n], s); err != nil {
		return nil, nil, fmt.Errorf("backup: the header: %w", err)
	}
	return s, rest[4+n:], nil
}

// Header is a checked header of a backup file.
type Header struct {
	*backupv1.FileHeader
	NodeName string          // the name of the node in the manifest chain
	Network  string          // the ID of the network (the manifest)
	Chain    *manifest.Chain // the manifest chain of the header
	Voters   int             // the voters of the current manifest of the chain
	Attested int             // the voters that attested the state hash
	Created  time.Time       // CreatedMs
}

// VerifyFile checks a backup file of format 2 without the age key (plan 44 §3.7): the manifest chain from the network
// fingerprint, the node of the signature in the current manifest of that chain, the signature of the header, the
// hash and the size of the age data, and the attestations of a majority of the voters of the current manifest for
// the state hash of the header. A file of format 1 is an error (it has no header).
func VerifyFile(file, fingerprint []byte) (*Header, error) {
	signed, data, err := Split(file)
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, errors.New("backup: the file has the format 1 (only the age data): no header to check; check it " +
			"with the age key (-identity)")
	}
	h := &backupv1.FileHeader{}
	if err := proto.Unmarshal(signed.GetBody(), h); err != nil {
		return nil, fmt.Errorf("backup: the header: %w", err)
	}
	if h.GetVersion() != 1 {
		return nil, fmt.Errorf("backup: the header version %d", h.GetVersion())
	}
	if !bytes.Equal(h.GetNetworkFingerprint(), fingerprint) {
		return nil, errors.New("backup: the file is of another network (the fingerprint differs)")
	}
	if len(h.GetManifests()) == 0 {
		return nil, errors.New("backup: the header has no manifest chain")
	}
	chain, err := manifest.New(h.GetManifests()[0], fingerprint)
	if err != nil {
		return nil, fmt.Errorf("backup: the manifest chain: %w", err)
	}
	for _, m := range h.GetManifests()[1:] {
		if err := chain.Append(m); err != nil {
			return nil, fmt.Errorf("backup: the manifest chain: %w", err)
		}
	}
	cur := chain.Current()
	out := &Header{FileHeader: h, Chain: chain, Network: cur.GetNetworkId(), Created: time.UnixMilli(h.GetCreatedMs()).UTC()}
	var nodeKey []byte
	for _, n := range cur.GetNodes() {
		if n.GetId() == h.GetNodeId() {
			nodeKey, out.NodeName = n.GetApiPubkey(), n.GetName()
		}
	}
	if nodeKey == nil {
		return nil, fmt.Errorf("backup: the node %s of the signature is not in the manifest chain", h.GetNodeId())
	}
	key := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: nodeKey}
	if err := sign.VerifyAll(sign.PurposeBackupFile, signed, key); err != nil {
		return nil, fmt.Errorf("backup: the signature of the header: %w", err)
	}
	sum := sha256.Sum256(data)
	if uint64(len(data)) != h.GetDataSize() || !bytes.Equal(sum[:], h.GetDataSha256()) {
		return nil, errors.New("backup: the age data differ from the header (changed or cut)")
	}
	var hash [32]byte
	if len(h.GetStateHash()) != len(hash) {
		return nil, errors.New("backup: the state hash of the header")
	}
	copy(hash[:], h.GetStateHash())
	for _, n := range cur.GetNodes() {
		if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		out.Voters++
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		for _, a := range h.GetAttestations() {
			if got, err := attest.Verify(a, fingerprint, n.GetId(), h.GetCheckpointIndex(), k); err == nil && got == hash {
				out.Attested++
				break
			}
		}
	}
	if out.Attested < sign.Majority(out.Voters) {
		return nil, fmt.Errorf("backup: %d of %d voters attested the state hash of the header, a majority is necessary",
			out.Attested, out.Voters)
	}
	return out, nil
}

// Open decrypts a backup file of format 1 or 2. For format 2 it also checks the header (VerifyFile with the
// fingerprint of the content) and that the content has the values of the header: a header that differs from the
// content stops a restore (plan 44 §3.7). The header is nil for format 1.
func Open(file []byte, identities ...age.Identity) (*backupv1.Backup, *Header, error) {
	signed, data, err := Split(file)
	if err != nil {
		return nil, nil, err
	}
	b, err := Decrypt(data, identities...)
	if err != nil {
		return nil, nil, err
	}
	if signed == nil {
		return b, nil, nil
	}
	h, err := VerifyFile(file, b.GetNetworkFingerprint())
	if err != nil {
		return nil, nil, err
	}
	if h.GetNodeId() != b.GetNodeId() || h.GetCreatedMs() != b.GetCreatedMs() || h.GetLastIndex() != b.GetLastIndex() ||
		h.GetCheckpointIndex() != b.GetCheckpointIndex() || !bytes.Equal(h.GetStateHash(), b.GetStateHash()) {
		return nil, nil, errors.New("backup: the header differs from the content of the file")
	}
	return b, h, nil
}

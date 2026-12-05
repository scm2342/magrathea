package fsm

import (
	"bytes"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) nodeCmd(by sign.Signer, signer string, t raftv1.CommandType, p proto.Message) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: t, Payload: s.Body, Signer: signer, Signatures: s.Signatures})
	return data
}

// TestRecordCredentialKey (ADR-0078, S-157): a credential node records the credential key once; the rotation and the
// shares need the key of the state, and the rotation sets the new key.
func TestRecordCredentialKey(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	mustApply(t, n.apply(n.report(n.f.node, n1, &raftv1.ReportNodeVersion{NodeId: n1, BinaryVersion: "0.38.0",
		Features: Features(), CredentialSharePubkey: bytes.Repeat([]byte{5}, 32)})))
	stateKey := func() []byte {
		var k []byte
		_ = n.db.QueryRow(`SELECT credential_pubkey FROM networks`).Scan(&k)
		return k
	}
	record := func(by sign.Signer, signer string, key []byte) []byte {
		return n.nodeCmd(by, signer, raftv1.CommandType_COMMAND_TYPE_RECORD_CREDENTIAL_KEY,
			&raftv1.RecordCredentialKey{CredentialPubkey: key})
	}
	key := bytes.Repeat([]byte{1}, 32)
	other := bytes.Repeat([]byte{2}, 32)

	// A signature of another key: refused.
	wantReject(t, n.apply(record(n.owner.key, n1, key)), "signature")
	wantReject(t, n.apply(record(n.f.node, n1, key[:16])), "key size")
	// A share of another key in the state: refused.
	if _, err := n.db.Exec(`INSERT INTO credential_key_shares VALUES (?, ?, ?, ?)`, n1, other,
		bytes.Repeat([]byte{8}, 32+box.AnonymousOverhead), n1); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(record(n.f.node, n1, key)), "not the key of the shares")
	if _, err := n.db.Exec(`DELETE FROM credential_key_shares`); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(record(n.f.node, n1, key)))
	if !bytes.Equal(stateKey(), key) {
		t.Fatalf("state key %x", stateKey())
	}
	wantReject(t, n.apply(record(n.f.node, n1, other)), "has a credential key")

	// A share of another key: refused.
	wantReject(t, n.apply(n.share(n.f.node, n1, &raftv1.ShareCredentialKey{NodeId: n1, CredentialPubkey: other,
		SealedKey: bytes.Repeat([]byte{8}, 32+box.AnonymousOverhead)})), "not the credential key of the state")

	// The rotation: the old key must be the key of the state; then the state has the new key.
	if _, err := n.db.Exec(`UPDATE networks SET credential_rotation_due = 1`); err != nil {
		t.Fatal(err)
	}
	rotate := func(old []byte) []byte {
		return n.nodeCmd(n.f.node, n1, raftv1.CommandType_COMMAND_TYPE_ROTATE_CREDENTIAL_KEY,
			&raftv1.RotateCredentialKey{OldPubkey: old, NewPubkey: other, Shares: []*raftv1.ShareCredentialKey{{NodeId: n1,
				CredentialPubkey: other, SealedKey: bytes.Repeat([]byte{8}, 32+box.AnonymousOverhead)}}})
	}
	wantReject(t, n.apply(record(n.f.node, n1, other)), "has a credential key")
	wantReject(t, n.apply(rotate(other)), "old key is not the credential key of the state")
	mustApply(t, n.apply(rotate(key)))
	if !bytes.Equal(stateKey(), other) {
		t.Fatalf("after the rotation: state key %x", stateKey())
	}
}

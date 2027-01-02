package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

// TestDeviceKeyProof (plan 79 §4.11, R-13 to R-15): the voter signs the key of a device in the scope of a gatekeeper
// (not of a device outside it); the device reads the statements and makes a proof that pkg/deviceproof verifies with
// the chain of GetChain. A key rotation keeps the device ID and gets a new statement; the proof with the old key is
// refused. A new join gives a new device ID. A revoked device gets no statement.
func TestDeviceKeyProof(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var ownerUser string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&ownerUser); err != nil {
		t.Fatal(err)
	}
	desk := e.enroll(e.makeUserToken(laptop, ownerUser, "auto"), "desk")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	// Before a gatekeeper: no statement.
	if _, err := e.srv.SignEntitlements(ctx); err != nil {
		t.Fatal(err)
	}
	statements := func(a *agent) *apiv1.GetOwnKeyStatementsResponse {
		t.Helper()
		r, err := a.client.GetOwnKeyStatements(ctx, connect.NewRequest(&apiv1.GetOwnKeyStatementsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	if r := statements(laptop); len(r.GetStatements()) != 0 || len(r.GetMissingVoters()) != 1 {
		t.Fatalf("a device in no scope: %v", r)
	}
	gid, gk := mustID(ids.Group), mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{
		Id: gid, Name: "managed"}}}, &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: &raftv1.SetDeviceGroups{
		DeviceId: laptop.id, GroupIds: []string{gid}}}}, &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{
		CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: key.Public().Key,
			Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid, Mode: "verdict",
				ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.srv.SignEntitlements(ctx); err != nil {
		t.Fatal(err)
	}
	r := statements(laptop)
	if len(r.GetStatements()) != 1 || len(r.GetMissingVoters()) != 0 {
		t.Fatalf("the statements of the device in the scope: %v", r)
	}
	if r := statements(desk); len(r.GetStatements()) != 0 {
		t.Fatalf("a device outside the scope: %v", r)
	}
	// The round signs again only when it is necessary.
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Fatalf("a second round: %d %v", n, err)
	}

	gkc := e.gkClient(key)
	chain, err := gkc.GetChain(ctx, connect.NewRequest(&apiv1.GetChainRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	chainFile, err := signed.ChainFile(chain.Msg.GetChain().GetManifests())
	if err != nil {
		t.Fatal(err)
	}
	v, err := deviceproof.New(deviceproof.Policy{Pin: hex.EncodeToString(e.net.Fingerprint), Chain: chainFile, Audience: "wonko"})
	if err != nil {
		t.Fatal(err)
	}
	data := sha256.Sum256([]byte("the key of wonko"))
	prove := func(a *agent, epoch uint64, sts []*signv1.Signed, nonce byte) (*deviceproof.Result, error) {
		t.Helper()
		text, err := deviceproof.Make(a.signer, &signv1.DeviceProofBody{Version: 1, NetworkId: e.net.NetworkID,
			DeviceId: a.id, KeyEpoch: epoch, Audience: "wonko", Data: data[:], Nonce: bytes.Repeat([]byte{nonce}, 16),
			TimeMs: time.Now().UnixMilli()}, sts)
		if err != nil {
			t.Fatal(err)
		}
		return v.Verify(text, data[:])
	}
	res, err := prove(laptop, 0, r.GetStatements(), 1)
	if err != nil || res.DeviceID != laptop.id || res.KeyEpoch != 0 {
		t.Fatalf("the proof: %+v %v", res, err)
	}
	// The scope of the gatekeeper lists the same key epoch and key ID.
	scope, err := gkc.ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{}))
	if err != nil || len(scope.Msg.GetDevices()) != 1 || scope.Msg.GetDevices()[0].GetKeyId() != res.KeyID {
		t.Fatalf("the scope: %v %v", scope, err)
	}

	// R-15: a key rotation keeps the device ID; the voter signs the new key.
	oldSigner, oldStatements := laptop.signer, r.GetStatements()
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rot, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: laptop.id, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: time.Now().UnixMilli()},
		laptop.signer, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rot})); err != nil {
		t.Fatal(err)
	}
	laptop.signer = newSigner
	laptop.client = apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, newSigner, e.net.NodeID), e.url)
	if r := statements(laptop); len(r.GetStatements()) != 0 {
		t.Fatalf("a statement of the old key after the rotation: %v", r)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n == 0 {
		t.Fatalf("the round after the rotation: %d %v", n, err)
	}
	r = statements(laptop)
	if res, err := prove(laptop, 1, r.GetStatements(), 2); err != nil || res.DeviceID != laptop.id || res.KeyEpoch != 1 {
		t.Fatalf("the proof after the rotation: %+v %v", res, err)
	}
	// The old key with the old statements still verifies offline until the end of the statements (a proof says "this
	// device had this key"); the old key with the new statements does not.
	laptop.signer = oldSigner
	if _, err := prove(laptop, 1, r.GetStatements(), 3); deviceproof.ReasonOf(err) != deviceproof.ReasonBadSignature {
		t.Fatalf("the old key with the new statements: %v", err)
	}
	if _, err := prove(laptop, 0, oldStatements, 4); err != nil {
		t.Fatalf("the old key with its statements: %v", err)
	}
	laptop.signer = newSigner

	// A new join is a new device ID.
	again := e.enroll(e.makeUserToken(laptop, ownerUser, "auto"), "laptop-2")
	if again.id == laptop.id {
		t.Fatal("a new join has the same device ID")
	}
	// A revoked device has no statement (and can not call the API).
	if _, err := e.state.Exec(`UPDATE devices SET state = 'revoked' WHERE id = ?`, laptop.id); err != nil {
		t.Fatal(err)
	}
	if sts, err := e.srv.SignEntitlements(ctx); err != nil {
		t.Fatalf("%d %v", sts, err)
	}
	var rows int
	if err := e.state.QueryRow(`SELECT count(*) FROM device_key_signatures WHERE device_id = ? AND key_epoch = 1`,
		laptop.id).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("the statement rows: %d %v", rows, err)
	}
	if _, err := laptop.client.GetOwnKeyStatements(ctx, connect.NewRequest(&apiv1.GetOwnKeyStatementsRequest{})); err == nil {
		t.Fatal("a revoked device reads statements")
	}
}

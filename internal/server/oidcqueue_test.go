package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidctest"
)

// TestOidcEnrollWithoutQuorum (question 210): without quorum, a new device of a known user that is not lapsed is
// enrolled from the IP pool lease into the local queue, pending with only the bootstrap certificate; the replay
// makes it a device of the cluster with the mode of the rules. The first login of a new user needs quorum.
func TestOidcEnrollWithoutQuorum(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	ip := oidctest.New("mg")
	defer ip.Close()
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	idp := mustID(ids.Idp)
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: ip.Issuer, InsecureHttp: true, KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}}}), op(&raftv1.SetUserIdp{UserId: user, IdpId: idp, IdpKey: "sub-alice"}),
		op(&raftv1.SetIdentityRules{Text: "enroll corp mode auto\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The first login activates the invited owner (RecordIdpLogin).
	entry, _ := nodeCommand(e.srv.signer, e.srv.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
		&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: time.Now().UnixMilli()})
	if err := e.srv.apply(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.KeepLease(ctx, 4); err != nil {
		t.Fatal(err)
	}
	real := e.srv.cfg.Raft
	e.srv.cfg.Raft = noQuorum{real}

	enroll := func(sub, name string) (*apiv1.CompleteOidcEnrollResponse, error) {
		t.Helper()
		ip.Subject = sub
		req, _, _ := e.enrollRequest("", name, func(b *apiv1.EnrollBody) { b.TokenHash, b.Idp = nil, "corp" })
		c := e.enrollClient()
		begin, err := c.BeginOidcEnroll(ctx, connect.NewRequest(&apiv1.BeginOidcEnrollRequest{Body: req.GetBody(), Flow: "device"}))
		if err != nil {
			return nil, err
		}
		ip.Approve(begin.Msg.GetBegin().GetUserCode())
		resp, err := c.CompleteOidcEnroll(ctx, connect.NewRequest(&apiv1.CompleteOidcEnrollRequest{
			Challenge: begin.Msg.GetBegin().GetChallenge(), Body: req.GetBody()}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	if _, err := enroll("sub-new", "other-pc"); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("a new user without quorum: %v", err)
	}
	r, err := enroll("sub-alice", "alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	en := r.GetEnrollment()
	if en.GetState() != apiv1.DeviceState_DEVICE_STATE_PENDING || en.GetCerts().GetBootstrapCert() == nil ||
		en.GetCerts().GetOperationalCert() != nil {
		t.Fatalf("the queued device: %v, operational %v", en.GetState(), en.GetCerts().GetOperationalCert() != nil)
	}
	e.srv.cfg.Raft = real
	if done, err := e.srv.replayQueue(ctx); err != nil || !done {
		t.Fatalf("replay: %v %v", done, err)
	}
	var state, owner2 string
	if err := e.state.QueryRow(`SELECT state, owner_user_id FROM devices WHERE id = ?`, en.GetDeviceId()).Scan(&state, &owner2); err != nil ||
		state != "active" || owner2 != user {
		t.Fatalf("after the replay: %s %s %v", state, owner2, err)
	}
}

package server

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestLapsedDevice (release 0.21, plan 32 §2.4, question 182): a lapse of the refresher makes the active device of
// the user lapsed: no operational certificate, its operational certificates on the blocklist, the bootstrap
// certificate still renews; a login with OIDC (RecordIdpLogin) makes it active again.
func TestLapsedDevice(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // the gate of the operations and commands of release 0.21
		t.Fatal(err)
	}
	idp := mustID(ids.Idp)
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}}}), op(&raftv1.SetUserIdp{UserId: user, IdpId: idp, IdpKey: "sub-alice"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	apply := func(typ raftv1.CommandType, m proto.Message) {
		t.Helper()
		entry, err := nodeCommand(e.srv.signer, e.srv.cfg.NodeID, typ, m)
		if err == nil {
			err = e.srv.apply(ctx, entry)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	login := &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", SealedRefreshToken: []byte("x"),
		TimeMs: time.Now().UnixMilli()}
	apply(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, login)
	if _, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	apply(raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE, &raftv1.TakeRefresherLease{TimeMs: time.Now().UnixMilli(),
		UntilMs: time.Now().Add(time.Minute).UnixMilli()})
	apply(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH, &raftv1.RecordIdpRefresh{TimeMs: time.Now().UnixMilli(),
		Results: []*raftv1.IdpRefreshResult{{UserId: user, IdpId: idp, Lapse: "refused"}}})
	var state string
	if err := e.state.QueryRow(`SELECT state FROM devices WHERE id = ?`, owner.id).Scan(&state); err != nil || state != "lapsed" {
		t.Fatalf("the device after the lapse: %s %v", state, err)
	}
	if _, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("an operational renewal of a lapsed device: %v", err)
	}
	if r, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); err != nil ||
		r.Msg.GetCerts().GetBootstrapCert() == nil {
		t.Errorf("the bootstrap renewal of a lapsed device: %v", err)
	}
	ops, err := column(ctx, e.state, `SELECT hex(fingerprint) FROM issued_certs WHERE device_id = ? AND kind = 'operational'`, owner.id)
	if err != nil {
		t.Fatal(err)
	}
	bl, err := e.srv.blocklist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var blocked []string
	for _, fp := range bl {
		blocked = append(blocked, strings.ToUpper(hex.EncodeToString(fp)))
	}
	for _, fp := range ops {
		if !slices.Contains(blocked, fp) {
			t.Errorf("the operational certificate %s of the lapsed device is not on the blocklist", fp)
		}
	}
	if !lapsedAllowed("/magrathea.api.v1.AuthService/BeginOidcLogin") || lapsedAllowed("/magrathea.api.v1.AdminService/ListDevices") {
		t.Error("the procedures of a lapsed device")
	}
	// A login resumes the device.
	login.TimeMs = time.Now().UnixMilli()
	apply(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, login)
	if err := e.state.QueryRow(`SELECT state FROM devices WHERE id = ?`, owner.id).Scan(&state); err != nil || state != "active" {
		t.Errorf("the device after the login: %s %v", state, err)
	}
}

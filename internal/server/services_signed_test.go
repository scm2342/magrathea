package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestServiceSignedIdentity (plan 71 §3, §5): with a recorded signing key and the option identity, RenewService gives
// the statement of the signing key with each certificate, for the field service with the name of the host. The
// configuration of the host has the key, the field service and the state. Without the option: the certificate, no
// statement, and the state identity-off. Without the gate: no state and no statement.
func TestServiceSignedIdentity(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	var identity, share string
	if err := e.state.QueryRow(`SELECT i.id, (SELECT id FROM groups WHERE name = 'share-git') FROM service_identities i
		WHERE i.service_id = ?`, svc).Scan(&identity, &share); err != nil {
		t.Fatal(err)
	}
	put := func(on bool) {
		t.Helper()
		if res := e.changeSet(laptop, op(&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web.id},
			Ports: []uint32{443}, Groups: []string{share}, ZoneNames: []string{"git"}, Identity: on})); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	nebula, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	signing, _, _ := sign.GenerateEd25519()
	s, err := sign.SignMessage(sign.PurposeServiceKeys, &signv1.ServiceKeys{Version: 2, NetworkId: e.net.NetworkID,
		IdentityId: identity, DeviceId: web.id, NebulaPubkey: nebula, SigningPubkey: signing.Public().Key,
		TimeMs: time.Now().UnixMilli()}, web.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := web.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	// Plan 71 §8: the admin frontends show whether the identity has a signing key.
	var user string
	if err := e.state.QueryRow(`SELECT id FROM users LIMIT 1`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	hasKey := func() bool {
		t.Helper()
		sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
		l, err := (&adminService{e.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
		if err != nil || len(l.Msg.GetServices()) != 1 || len(l.Msg.GetServices()[0].GetIdentities()) != 1 {
			t.Fatalf("ListDeviceServices: %v %v", l, err)
		}
		return l.Msg.GetServices()[0].GetIdentities()[0].GetSigningKey()
	}
	if !hasKey() {
		t.Error("the list of the services has no signing key")
	}
	renew := func() *signv1.Signed {
		t.Helper()
		r, err := web.client.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identity}))
		if err != nil || len(r.Msg.GetCert()) == 0 {
			t.Fatalf("the certificate: %v", err)
		}
		return r.Msg.GetServiceidKey()
	}
	check := func(what, state string, key []byte) {
		t.Helper()
		e.srv.cacheMu.Lock()
		e.srv.cache = nil
		e.srv.cacheMu.Unlock()
		c := snapService(t, e, web.id)
		name := "gitlab.web1"
		if state == "" {
			name = ""
		}
		if c.GetSignedState() != state || c.GetSignedService() != name || !bytes.Equal(c.GetSigningPubkey(), key) {
			t.Errorf("%s: the state %q, the service %q, the key %x", what, c.GetSignedState(), c.GetSignedService(),
				c.GetSigningPubkey())
		}
		if c.GetIdentityName() != "gitlab.web1" { // plan 74 step b: also without the gate of the signed identity
			t.Errorf("%s: the identity name %q", what, c.GetIdentityName())
		}
	}

	check("without the option", "identity-off", signing.Public().Key)
	if st := renew(); st != nil {
		t.Error("a statement without the option identity")
	}
	put(true)
	check("with the option", "possible", signing.Public().Key)
	raw := renew()
	if raw == nil {
		t.Fatal("no statement")
	}
	if err := sign.VerifyAll(sign.PurposeServiceIDKey, raw, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: e.srv.cfg.NodeKey.Public().(ed25519.PublicKey)}); err != nil {
		t.Errorf("the signature: %v", err)
	}
	st := &signv1.ServiceIdKey{}
	if err := proto.Unmarshal(raw.GetBody(), st); err != nil {
		t.Fatal(err)
	}
	if st.GetService() != "gitlab.web1" || st.GetPublicationId() != identity || st.GetNetworkId() != e.net.NetworkID ||
		!bytes.Equal(st.GetSigningPubkey(), signing.Public().Key) || !bytes.Equal(st.GetNebulaPubkey(), nebula) ||
		st.GetNotAfterMs() <= time.Now().UnixMilli() {
		t.Errorf("the statement: %v", st)
	}

	// The capability for TCP is sufficient for the table of the callers (a host without unix backends).
	if _, err := e.state.Exec(`UPDATE device_postures SET features = ? WHERE device_id = ?`,
		devfeature.ServiceProxy+"\n"+devfeature.ServiceIdentityTCP, web.id); err != nil {
		t.Fatal(err)
	}
	check("with the capability for TCP", "possible", signing.Public().Key)
	if c := snapService(t, e, web.id); !c.GetIdentity() || len(c.GetCallers()) == 0 {
		t.Errorf("no table for a host with only the capability for TCP: %v", c)
	}

	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureServiceIdentitySigned); err != nil {
		t.Fatal(err)
	}
	check("without the gate", "", nil)
	if st := renew(); st != nil {
		t.Error("a statement without the gate")
	}
	if _, err := e.state.Exec(`UPDATE service_identities SET signing_pubkey = NULL`); err != nil {
		t.Fatal(err)
	}
	if hasKey() {
		t.Error("the list shows a signing key that is not recorded")
	}
	// S-649 (SR-2026-12-29): before the gate check/fixes-0.58, the bundle of release 0.57 (no identity name), so that
	// the nodes of 0.57 and 0.58 give the same agreement hash during the update.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureFixes058); err != nil {
		t.Fatal(err)
	}
	e.srv.cacheMu.Lock()
	e.srv.cache = nil
	e.srv.cacheMu.Unlock()
	if c := snapService(t, e, web.id); c.GetIdentityName() != "" {
		t.Errorf("the identity name %q before the gate", c.GetIdentityName())
	}
}

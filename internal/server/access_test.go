package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// dueIn gives the device a confirmation that is due after d from now (plan 68): an own confirmation limit of 7 days
// (the minimum of a service device) and a confirmation 7 days − d ago. It returns the due time.
func dueIn(t *testing.T, e *env, device string, now time.Time, d time.Duration) time.Time {
	t.Helper()
	week := 7 * 24 * time.Hour
	from := now.Add(d - week).UnixMilli()
	if _, err := e.state.Exec(`UPDATE devices SET confirm_ms = ?1, confirmed_ms = ?2, created_ms = ?2 WHERE id = ?3`,
		week.Milliseconds(), from, device); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = min(idle_start_ms, ?)`, from); err != nil {
		t.Fatal(err)
	}
	return now.Add(d)
}

// wantNotAfter checks that the certificate ends at the due time (whole seconds).
func wantNotAfter(t *testing.T, what string, pem []byte, due time.Time) {
	t.Helper()
	if len(pem) == 0 {
		t.Errorf("%s: no certificate", what)
		return
	}
	if got, want := parseCert(t, pem).NotAfter(), due.Truncate(time.Second); !got.Equal(want) {
		t.Errorf("%s: the certificate ends at %v, want the due time %v", what, got, want)
	}
}

// TestAccessCap (plan 68 §4.2, question 593, CON-02, SEC-02, SEC-10): after the gate check/session-limit, no
// certificate of a device is valid after the due time of its confirmation, on each path that issues one: Renew,
// GetEnrollmentStatus, RotateKeys and the certificate of a bridge identity. In the last 10 minutes the node refuses the
// operational certificate with the reason access-ending, and a refusal takes no token of the rate limit (SEC-08).
func TestAccessCap(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	due := dueIn(t, e, laptop.id, now, 3*time.Hour)

	r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true, Bootstrap: true}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "Renew", r.Msg.GetCerts().GetOperationalCert(), due)
	if b := parseCert(t, r.Msg.GetCerts().GetBootstrapCert()); !b.NotAfter().After(due.Add(24 * time.Hour)) {
		t.Errorf("the bootstrap certificate is capped: %v", b.NotAfter())
	}
	ec := apiv1connect.NewEnrollServiceClient(apiclient.New([][]byte{e.net.TLSPin}, laptop.signer, e.net.NodeID), e.url)
	st, err := ec.GetEnrollmentStatus(ctx, connect.NewRequest(&apiv1.GetEnrollmentStatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "GetEnrollmentStatus", st.Msg.GetCerts().GetOperationalCert(), due)
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rot, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: laptop.id, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: now.UnixMilli()},
		laptop.signer, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	rr, err := laptop.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rot}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "RotateKeys", rr.Msg.GetCerts().GetOperationalCert(), due)
	laptop.signer = newSigner
	laptop.client = apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, newSigner, e.net.NodeID), e.url)

	// The bridge of the device (mg:wireguard-bridge).
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: laptop.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, _ := pki.NewNebulaKey()
	s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: laptop.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		TimeMs:          now.UnixMilli()}, laptop.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Second) // after the record of the key (issueAfter)
	e.srv.cfg.Now = func() time.Time { return later }
	br, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "RenewWireGuardBridge", br.Msg.GetCert(), due)

	// 5 minutes before the end: access-ending, on each try, without a token of the rate limit.
	end := due.Add(-5 * time.Minute)
	e.srv.cfg.Now = func() time.Time { return end }
	for i := range e.srv.limits.cfg.RenewBurst + 2 {
		_, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(fmt.Sprint(err), "access-ending") {
			t.Fatalf("renewal %d 5 minutes before the end: %v", i, err)
		}
	}
	if _, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("the bridge certificate 5 minutes before the end: %v", err)
	}
	// After the end: the reason of the confirmation.
	after := due.Add(time.Minute)
	e.srv.cfg.Now = func() time.Time { return after }
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); connect.CodeOf(err) !=
		connect.CodeFailedPrecondition || !strings.Contains(fmt.Sprint(err), "confirmation due") {
		t.Errorf("the renewal after the end: %v", err)
	}
}

// TestAccessCapService (plan 68 §4.2, SEC-02): the certificate of a service identity of a device (mg:device-service)
// ends at the due time of its host.
func TestAccessCapService(t *testing.T) {
	e, _, web, svc := serviceEnv(t)
	ctx := context.Background()
	var identity string
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := pki.NewNebulaKey()
	now := time.Now()
	s, err := sign.SignMessage(sign.PurposeServiceKeys, &signv1.ServiceKeys{Version: 1, NetworkId: e.net.NetworkID,
		IdentityId: identity, DeviceId: web.id, NebulaPubkey: pub, TimeMs: now.UnixMilli()}, web.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := web.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Second)
	e.srv.cfg.Now = func() time.Time { return later }
	due := dueIn(t, e, web.id, later, 2*time.Hour)
	r, err := web.client.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identity}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "RenewService", r.Msg.GetCert(), due)
}

// TestAccessCapGate (plan 68 §4.10): before the gate check/session-limit the node does not cap the certificates.
func TestAccessCapGate(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = 'check/session-limit'`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	due := dueIn(t, e, laptop.id, now, 3*time.Hour)
	r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	if c := parseCert(t, r.Msg.GetCerts().GetOperationalCert()); !c.NotAfter().After(due) {
		t.Errorf("a capped certificate before the gate: %v", c.NotAfter())
	}
}

// TestAccessCapOnePath (plan 68 §4.2, CON-02): each certificate of a device goes through the one helper issueCert,
// which caps the lifetime. A call of Issue of a CA in another function of this package fails this test; the only
// exception is the certificate of this server node (no device).
func TestAccessCapOnePath(t *testing.T) {
	allowed := map[string]bool{"issueCert": true, "NodeCertificate": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Issue" && len(call.Args) == 2 &&
					!allowed[fn.Name.Name] {
					t.Errorf("%s: %s calls Issue of a CA without issueCert (the cap of plan 68 §4.2)",
						fset.Position(call.Pos()), fn.Name.Name)
				}
				return true
			})
		}
	}
}

// TestAccessCapQueued (plan 68 §4.2, CON-15, SEC-13): a device of the local queue (not in the state yet) gets the
// limits of the layers above it from the view, and its confirmation time is its creation: its certificate ends at
// the due time too.
func TestAccessCapQueued(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	prf := mustID(ids.Profile)
	tokenValue, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(tokenValue))
	week := 7 * 24 * time.Hour
	if res := e.changeSet(owner,
		op(&raftv1.PutProfile{Id: prf, Name: "fleet", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		admin.Op(&raftv1.SetIdleLimit{SubjectId: prf, IdleMs: -1, ConfirmMs: week.Milliseconds()}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(tokenValue)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := e.srv.KeepLease(ctx, 4); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.Raft = noQuorum{e.srv.cfg.Raft}
	web := e.enroll(tokenValue, "web1")
	var created int64
	view, err := e.srv.view(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := view.QueryRow(`SELECT created_ms FROM devices WHERE id = ?`, web.id).Scan(&created); err != nil {
		t.Fatal(err)
	}
	due := time.UnixMilli(created).Add(week)
	later := due.Add(-2 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	r, err := web.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	wantNotAfter(t, "Renew of a queued device", r.Msg.GetCerts().GetOperationalCert(), due)
}

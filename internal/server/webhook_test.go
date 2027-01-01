package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestWebhookSender (release 0.33, plan 41 §2.3, ADR-0068, P-05, P-06, P-10): the credential node takes the lease
// and sends the waiting events of one kind in one post with the HMAC of the secret; a loopback receiver is refused
// (the tests permit it after the first try); a redirect is a failure; the text has fixed words, and a hostile claimed
// name is only in the objects, cleaned and marked as not verified; GetWebhook shows no secret.
func TestWebhookSender(t *testing.T) {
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
	var mu sync.Mutex
	var posts []*http.Request
	var bodies [][]byte
	status := http.StatusNoContent
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		posts, bodies = append(posts, r), append(bodies, b)
		code := status
		mu.Unlock()
		if code == http.StatusFound {
			w.Header().Set("Location", "https://example.com/")
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(strings.Repeat("x", 10000)))
	}))
	defer recv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(recv.Certificate())
	e.srv.webhook.roots = roots
	e.srv.webhook.dialTo = recv.Listener.Addr().String() // the URL has the name of the certificate
	secret := []byte("the secret of the receiver")
	sealed, err := credential.SealBytes(pub, secret)
	if err != nil {
		t.Fatal(err)
	}
	sealedURL, err := credential.SealBytes(pub, []byte("https://example.com/hook"))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []*raftv1.Operation{op(&raftv1.SetWebhook{Url: "https://example.com", SealedSecret: sealed, SealedUrl: sealedURL}),
		op(&raftv1.SetRequestAccess{On: true})} {
		if res := e.changeSet(owner, o); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	c := e.enrollClient()
	for i, name := range []string{"<a href=x>*Dana*</a>", "Eve"} {
		req, _, _ := e.enrollRequest("", []string{"phone", "tablet"}[i], func(b *apiv1.EnrollBody) { b.TokenHash = nil })
		if _, err := c.RequestAccess(ctx, connect.NewRequest(&apiv1.RequestAccessRequest{Body: req.GetBody(),
			ClaimedName: name})); err != nil {
			t.Fatal(err)
		}
	}
	step := func() {
		t.Helper()
		e.srv.webhook.mu.Lock()
		e.srv.webhook.last = time.Time{}
		clear(e.srv.webhook.retry)
		e.srv.webhook.mu.Unlock()
		if err := e.srv.WebhookStep(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	step() // loopback: refused at the connection
	mu.Lock()
	if len(posts) != 0 {
		t.Fatal("a post to a loopback receiver")
	}
	mu.Unlock()
	e.srv.webhook.allowLoopback = true
	status = http.StatusFound
	step() // a redirect: a failure, not followed
	mu.Lock()
	if len(posts) != 1 {
		t.Fatalf("%d posts after the redirect", len(posts))
	}
	status = http.StatusNoContent
	mu.Unlock()
	step()
	mu.Lock()
	defer mu.Unlock()
	if len(posts) != 2 {
		t.Fatalf("%d posts", len(posts))
	}
	r, body := posts[1], bodies[1]
	if r.Header.Get(WebhookSignatureHeader) != WebhookSignature(secret, body) || r.URL.Path != "/hook" {
		t.Errorf("the signature or the path: %q %q", r.Header.Get(WebhookSignatureHeader), r.URL.Path)
	}
	var b webhookBody
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatal(err)
	}
	if b.Kind != fsm.EventAccessRequested || b.Count != 2 || len(b.Events) != 2 ||
		b.Text != "Magrathea home: 2 access requests wait" {
		t.Errorf("the body: %s", body)
	}
	for _, o := range b.Objects {
		if o.Type == "person" && (o.Verified || strings.ContainsAny(o.Name, "\n\x00")) {
			t.Errorf("a claimed name: %+v", o)
		}
	}
	var waiting, delivered int
	if err := e.state.QueryRow(`SELECT count(*) FILTER (WHERE state = 'waiting'), count(*) FILTER (WHERE state = 'delivered')
		FROM webhook_events`).Scan(&waiting, &delivered); err != nil || waiting != 0 || delivered != 2 {
		t.Errorf("the events in the state: %d waiting, %d delivered, %v", waiting, delivered, err)
	}
}

// TestWebhookText (P-05): fixed words; the network name without markup and links.
func TestWebhookText(t *testing.T) {
	if got := webhookText("home", fsm.EventDevicePending, 1); got != "Magrathea home: 1 device waits for an approval" {
		t.Error(got)
	}
	if got := webhookText("home", fsm.EventIdentityLimit, 2); got != "Magrathea home: alert: 2 identities of the caller "+
		"wait for the limit" {
		t.Error(got)
	}
	if got := webhookText("<https://evil|click>*x*", fsm.EventOldVoter, 1); strings.ContainsAny(got, "<>|*:/") &&
		!strings.HasPrefix(got, "Magrathea httpsevilclickx: ") {
		t.Error(got)
	}
}

// TestRotationReseals (S-74, SR-2026-12-03): a new credential key seals the webhook (and the other values) to the new
// key, so that the sender can still open them.
func TestRotationReseals(t *testing.T) {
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
	sec, _ := credential.SealBytes(pub, []byte("the secret of the receiver"))
	u, _ := credential.SealBytes(pub, []byte("https://example.com/hook"))
	if res := e.changeSet(owner, op(&raftv1.SetWebhook{Url: "https://example.com", SealedSecret: sec, SealedUrl: u})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`UPDATE networks SET credential_rotation_due = 1`); err != nil {
		t.Fatal(err)
	}
	newPriv, err := e.srv.RotateCredentialKey(ctx)
	if err != nil || newPriv == nil {
		t.Fatalf("rotation: %v", err)
	}
	newPub, _ := e.srv.credentialKey()
	n, _ := e.srv.network(ctx)
	w, ok, err := fsm.LoadWebhook(ctx, e.srv.cfg.State, n.id)
	if err != nil || !ok {
		t.Fatalf("the webhook after the rotation: %v %v", ok, err)
	}
	if got, err := openWebhookURL(newPub, newPriv, w); err != nil || got != "https://example.com/hook" {
		t.Errorf("the URL with the new key: %q %v", got, err)
	}
	if s, err := credential.OpenBytes(newPub, newPriv, w.SealedSecret); err != nil || string(s) != "the secret of the receiver" {
		t.Errorf("the secret with the new key: %q %v", s, err)
	}
}

// TestLeaveNetworkAuditOSUser (S-82, SR-2026-12-03): a long OS user in a self-revocation does not replace the
// details of the audit event device.left with "truncated": the source and the reason stay.
func TestLeaveNetworkAuditOSUser(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	n, _ := e.srv.network(ctx)
	body := &signv1.DeviceSelfRevocation{Version: 1, NetworkId: n.id, DeviceId: owner.id, TimeMs: time.Now().UnixMilli(),
		OsUser: strings.Repeat("x", 10000)}
	signed, err := sign.SignMessage(sign.PurposeLeave, body, owner.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.enrollClient().LeaveNetwork(ctx, connect.NewRequest(&apiv1.LeaveNetworkRequest{Revocation: signed})); err != nil {
		t.Fatal(err)
	}
	rows, err := e.local.Query(`SELECT payload FROM local_audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var b []byte
		_ = rows.Scan(&b)
		ev := &raftv1.AuditEvent{}
		if proto.Unmarshal(b, ev) == nil && ev.GetAction() == "device.left" {
			found = true
			if d := string(ev.GetDetails()); !strings.Contains(d, `"source"`) || !strings.Contains(d, "left by the device") {
				t.Errorf("the details of device.left: %.200s", d)
			}
		}
	}
	if !found {
		t.Error("no audit event device.left")
	}
}

// TestWebhookParallel (S-83, SR-2026-12-03): the posts of the kinds of one step run at the same time, so that a slow
// receiver delays the step (in the main loop of the node) by about one post, not by one post for each kind.
func TestWebhookParallel(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := credential.GenerateKey()
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer recv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(recv.Certificate())
	e.srv.webhook.roots, e.srv.webhook.allowLoopback, e.srv.webhook.dialTo = roots, true, recv.Listener.Addr().String()
	sec, _ := credential.SealBytes(pub, []byte("the secret of the receiver"))
	u, _ := credential.SealBytes(pub, []byte("https://example.com/hook"))
	if res := e.changeSet(owner, op(&raftv1.SetWebhook{Url: "https://example.com", SealedSecret: sec, SealedUrl: u})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	for _, kind := range []string{fsm.EventConfigRollback, fsm.EventLogDiverged, fsm.EventOldVoter} {
		e.srv.RecordAlert(ctx, kind, "")
	}
	start := time.Now()
	if err := e.srv.WebhookStep(ctx, true); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Errorf("a step with 3 kinds and a receiver of 1 s took %v", d)
	}
}

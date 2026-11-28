package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula/cert"
)

// TestCARotationNode (F11 of plan 30, ADR-0047): the node proposes its next CA (one voter: accepted at once); the
// bundles have both CAs; the node signs with the new CA only after the overlap L.
func TestCARotationNode(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if l, err := e.srv.Overlap(ctx); err != nil || l < NodeCertLifetime {
		t.Fatalf("overlap %v %v", l, err)
	}
	next, err := pki.NewCA("n1.next", DefaultCALifetime, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	nextPEM, _, _ := next.MarshalPEM()
	if err := e.srv.ProposeCARotation(ctx, next); err != nil {
		t.Fatal(err)
	}
	m, err := e.srv.CurrentManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.GetNodes()[0].GetNextCaCertificate(), nextPEM) {
		t.Fatal("the manifest does not have the next CA")
	}
	if waiting, err := e.srv.CARotationWaiting(ctx); err != nil || waiting {
		t.Fatalf("waiting %v %v", waiting, err)
	}
	e.srv.SetCAs(e.net.CA, next)
	if ca, err := e.srv.signingCA(ctx); err != nil || ca != e.net.CA {
		t.Fatalf("before the overlap: the new CA signs (%v)", err)
	}
	a := e.enroll(e.net.OwnerToken, "laptop")
	if !bytes.Contains(a.resp.GetConfig().GetCaBundle(), nextPEM) {
		t.Error("the CA bundle does not have the next CA")
	}
	if issuer(t, a.resp.GetCerts().GetBootstrapCert()) != fingerprint(t, e.net.CA) {
		t.Error("the bootstrap certificate is not of the current CA")
	}
	e.srv.cfg.CAOverlap = 300 * time.Millisecond
	time.Sleep(400 * time.Millisecond)
	if ca, err := e.srv.signingCA(ctx); err != nil || ca != next {
		t.Fatalf("after the overlap: not the new CA (%v)", err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, a.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	b := e.enroll(e.makeUserToken(a, user, "auto"), "phone")
	if issuer(t, b.resp.GetCerts().GetBootstrapCert()) != fingerprint(t, next) {
		t.Error("after the overlap, the certificate is not of the new CA")
	}
}

func issuer(t *testing.T, pemBytes []byte) string {
	t.Helper()
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.Issuer()
}

func fingerprint(t *testing.T, ca *pki.CA) string {
	t.Helper()
	fp, err := ca.Cert.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

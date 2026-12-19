package fsm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
)

// testCA returns a root of the zone home.internal and the overlay 10.87.0.0/16 of the fixture (plan 60 §3.3); edit
// changes the template.
func testCA(t *testing.T, now time.Time, edit func(*x509.Certificate)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, overlay, _ := net.ParseCIDR("10.87.0.0/16")
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Home root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"home.internal"},
		PermittedIPRanges: []*net.IPNet{overlay}}
	if edit != nil {
		edit(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestDocumentAttachments (plan 60 §3, §4, §7): a CA certificate as an attachment of an announcement that is not
// required, behind the gate; the reader of the state machine; the risk class high and the owner rule; the hash of the
// version covers the attachments; a device whose agent does not report the capability does not get the version.
func TestDocumentAttachments(t *testing.T) {
	n := newAdminNet(t)
	now := n.f.now
	ca := testCA(t, now, nil)
	att := func(der []byte) []*signv1.Attachment {
		return []*signv1.Attachment{{Type: consent.AttachmentCACertificate, Label: "Root of the web sites", Content: der}}
	}
	id := newID(t, ids.Document, now)
	put := func(a []*signv1.Attachment) *raftv1.PutDocument {
		return &raftv1.PutDocument{DocumentId: id, Type: DocumentTypeAnnouncement, Title: "The CA of our web sites",
			Text: "Save the file and add it to the trust store.", Target: "network", Attachments: a}
	}
	node := n.f.manifest.GetNodes()[0].GetId()
	older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureAttachments })
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.50.0",
		Features: older})))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(put(att(ca))), nil)), featureAttachments)
	n.enableAll()

	edit := func(f func(*raftv1.PutDocument)) *raftv1.PutDocument {
		p := put(att(ca))
		f(p)
		return p
	}
	for _, c := range []struct {
		op   *raftv1.PutDocument
		want string
	}{
		{edit(func(p *raftv1.PutDocument) { p.Required = true }), "not required"},
		{edit(func(p *raftv1.PutDocument) { p.Type = DocumentTypeTerms }), "only an announcement"},
		{edit(func(p *raftv1.PutDocument) {
			p.Attachments = append(p.Attachments, att(ca)[0], att(ca)[0], att(ca)[0], att(ca)[0])
		}),
			"at most 4"},
		{edit(func(p *raftv1.PutDocument) { p.Attachments[0].Type = "file" }), "type"},
		{edit(func(p *raftv1.PutDocument) { p.Attachments[0].Label = "" }), "label"},
		{edit(func(p *raftv1.PutDocument) { p.Attachments[0].Label = strings.Repeat("x", 61) }), "label"},
		{put(att(testCA(t, now, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }))),
			"not the zone"},
		{put(att(testCA(t, now, func(c *x509.Certificate) { c.ExtKeyUsage = nil }))), "extended key usage"},
		{put(att([]byte("-----BEGIN CERTIFICATE-----"))), "CA certificate"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}

	// The review: high, the owner rule, the parsed certificate.
	olga := n.addUser("olga", "owner")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: olga.user, State: "active"}), nil)))
	rv, err := Preview(ctx, n.db, n.owner.user, ops(put(att(ca))), now.UnixMilli())
	if err != nil || rv.Risk != RiskHigh || !rv.SecondOwner {
		t.Fatalf("review: %+v %v", rv, err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "SHA-256 ") ||
		!strings.Contains(strings.Join(rv.Warnings, "\n"), "permitted names home.internal") {
		t.Errorf("the review does not show the certificate: %q", rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(put(att(ca))), nil)))
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil || d.GetVersion() != 1 || len(d.GetAttachments()) != 1 || string(d.GetAttachments()[0].GetContent()) != string(ca) {
		t.Fatalf("document: %v %v", d, err)
	}
	if string(consent.DocumentHash(n.f.payload.GetNetworkId(), d)) != string(d.GetHash()) {
		t.Error("the hash of the version does not cover the attachments as the agent computes it")
	}
	if hs, err := AttachmentHashes(ctx, n.db); err != nil || len(hs) != 1 || string(hs[0]) != string(d.GetHash()) {
		t.Errorf("the set of the statement: %x %v", hs, err)
	}
	// The same attachments: no new version; other attachments or none: a new version.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(put(att(ca))), nil)))
	if v := n.docVersion(id); v != 1 {
		t.Errorf("version %d after the same put", v)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true}), nil)),
		"attachments")

	// A device without the capability does not get the version; with it, it does.
	bob := n.addUser("bob")
	if ws, err := WaitingDocuments(ctx, n.db, bob.device); err != nil || len(ws) != 0 {
		t.Fatalf("an older agent gets a version with attachments: %v %v", ws, err)
	}
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, bob.device, n.f.payload.GetNetworkId(), n.nodeID(),
		"device/consent\n"+devfeature.ConsentAttachments); err != nil {
		t.Fatal(err)
	}
	if ws, err := WaitingDocuments(ctx, n.db, bob.device); err != nil || len(ws) != 1 {
		t.Fatalf("a new agent does not get the version: %v %v", ws, err)
	}

	mustApply(t, n.apply(n.changeSet(n.owner, ops(put(nil)), nil)))
	if v := n.docVersion(id); v != 2 {
		t.Errorf("version %d after the removal of the attachments", v)
	}
	if d, err := DocumentByHash(ctx, n.db, id, nil); err != nil || len(d.GetAttachments()) != 0 {
		t.Errorf("version 2 has attachments: %v %v", d, err)
	}
	if hs, err := AttachmentHashes(ctx, n.db); err != nil || len(hs) != 0 {
		t.Errorf("the set after the removal: %x %v", hs, err)
	}
}

func (n *adminNet) docVersion(id string) uint32 {
	n.t.Helper()
	var v uint32
	if err := n.db.QueryRow(`SELECT version FROM documents WHERE id = ?`, id).Scan(&v); err != nil {
		n.t.Fatal(err)
	}
	return v
}

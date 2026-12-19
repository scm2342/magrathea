package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attstmt"
	"github.com/scm2342/magrathea/internal/cacert"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
)

func testRoot(t *testing.T, now time.Time, dns string) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, overlay, _ := net.ParseCIDR("10.87.0.0/16")
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Home root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 24 * 365), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{dns}, PermittedIPRanges: []*net.IPNet{overlay}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestVerifyAttachment (plan 60 §3.4, §5.1): the agent gives an attachment only with a statement of the voters whose
// set has the hash of the version, and only when its own reader accepts the content with the limits of this device;
// "save" only on a platform of the table.
func TestVerifyAttachment(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC)
	fp := []byte("fp")
	m := &signv1.Manifest{Version: 5, NetworkId: "net_x"}
	var signers []sign.Signer
	for _, id := range []string{"a", "b", "c"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key})
	}
	zone, ranges := "home.internal", []netip.Prefix{netip.MustParsePrefix("10.87.0.0/16")}
	doc := func(der []byte) *apiv1.Document {
		d := &apiv1.Document{Id: "doc_1", Type: consent.TypeAnnouncement, Kind: "acknowledgement", Title: "CA", Text: "x",
			Version: 1, Attachments: []*signv1.Attachment{{Type: consent.AttachmentCACertificate, Label: "Root", Content: der}}}
		d.Hash = consent.DocumentHash("net_x", d)
		return d
	}
	statement := func(hashes ...[]byte) *apiv1.GetAttachmentStatementResponse {
		set := attstmt.SetHash(hashes)
		body, err := attstmt.Body(fp, 5, set, attstmt.Hour(now))
		if err != nil {
			t.Fatal(err)
		}
		return &apiv1.GetAttachmentStatementResponse{VersionHashes: hashes, Statement: freshness.Merge(
			attstmt.Answer(signers[0], fp, 5, set, now, body), attstmt.Answer(signers[1], fp, 5, set, now, body))}
	}
	good := doc(testRoot(t, now, zone))
	att := good.GetAttachments()[0]

	out, err := verifyAttachment(att, good.GetHash(), statement(good.GetHash()), fp, m, zone, ranges, "Home Net", now, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if !out.GetSavePermitted() || !strings.HasPrefix(out.GetFileName(), "home-net-ca-") || !strings.Contains(string(out.GetPem()), "BEGIN CERTIFICATE") ||
		out.GetPermittedNames()[0] != zone || !strings.Contains(out.GetNotice(), "Magrathea does not install it") {
		t.Errorf("the answer: %+v", out)
	}
	// Android: the fields, no save.
	if out, err := verifyAttachment(att, good.GetHash(), statement(good.GetHash()), fp, m, zone, ranges, "n", now, "android"); err != nil ||
		out.GetSavePermitted() || out.GetSaveRefusal() != cacert.NoSaveText {
		t.Errorf("android: %+v %v", out, err)
	}
	// One node gives another certificate with its own correct hash: not in the set of the voters.
	other := doc(testRoot(t, now, zone))
	if _, err := verifyAttachment(other.GetAttachments()[0], other.GetHash(), statement(good.GetHash()), fp, m, zone, ranges,
		"n", now, "linux"); !errors.Is(err, attstmt.ErrNotInSet) {
		t.Errorf("another certificate: %v", err)
	}
	// The node adds the hash to the set: the statement of the voters does not cover it.
	resp := statement(good.GetHash())
	resp.VersionHashes = append(resp.VersionHashes, other.GetHash())
	if _, err := verifyAttachment(other.GetAttachments()[0], other.GetHash(), resp, fp, m, zone, ranges, "n", now, "linux"); err == nil {
		t.Error("a set that the voters did not sign")
	}
	// No statement.
	if _, err := verifyAttachment(att, good.GetHash(), &apiv1.GetAttachmentStatementResponse{}, fp, m, zone, ranges, "n", now,
		"linux"); !errors.Is(err, attstmt.ErrNoStatement) {
		t.Errorf("no statement: %v", err)
	}
	// The voters signed a certificate without the limits of this device (another zone in the configuration of the
	// device): the reader of the agent refuses it.
	if _, err := verifyAttachment(att, good.GetHash(), statement(good.GetHash()), fp, m, "other.internal", ranges, "n", now,
		"linux"); err == nil || !strings.Contains(err.Error(), "not the zone") {
		t.Errorf("another zone: %v", err)
	}
}

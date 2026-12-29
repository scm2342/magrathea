package agent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// chainOf is a manifest chain with one node and its CA.
func chainOf(t *testing.T, ca *pki.CA) *manifest.Chain {
	t.Helper()
	caPEM, _, err := ca.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, _, _ := sign.GenerateEd25519()
	body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", Nodes: []*signv1.ManifestNode{{
		Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: key.Public().Key, CaCertificate: caPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, key)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// TestRenewalChecked (S-622): the agent does not take a renewed certificate for another key or of a CA that is not
// in the manifest chain; the error lets the agent ask the next node, and the current certificates stay.
func TestRenewalChecked(t *testing.T) {
	x := newAccessAgent(t)
	other, _ := pki.NewCA("other", 365*24*time.Hour, x.now.Add(-24*time.Hour))
	foreignKey, _, _ := pki.NewNebulaKey()
	issueWith := func(ca *pki.CA, key []byte) []byte {
		c, err := ca.Issue(pki.HostCertRequest{Name: "laptop", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
			PublicKey: key, Lifetime: 8 * time.Hour}, x.now)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := c.MarshalPEM()
		return p
	}
	before := x.a.currentCerts()
	for name, crt := range map[string][]byte{"another key": issueWith(x.ca, foreignKey),
		"another CA": issueWith(other, x.pub), "garbage": []byte("no certificate")} {
		x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
			return &apiv1.RenewResponse{Certs: &apiv1.CertBundle{OperationalCert: crt},
				State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}, nil
		}
		err := x.a.renew(context.Background(), nil)
		if err == nil || !retryable(context.Background(), err) {
			t.Errorf("%s: %v, want an error that asks the next node", name, err)
		}
		if got := x.a.currentCerts(); string(got.operational) != string(before.operational) {
			t.Errorf("%s: the certificate was taken", name)
		}
	}
	good := issueWith(x.ca, x.pub)
	x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		return &apiv1.RenewResponse{Certs: &apiv1.CertBundle{OperationalCert: good},
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}, nil
	}
	if err := x.a.renew(context.Background(), nil); err != nil {
		t.Fatalf("a good certificate: %v", err)
	}
	if got := x.a.currentCerts(); string(got.operational) != string(good) {
		t.Error("the good certificate was not taken")
	}
}

package embed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestJoinTextChecked (S-641, SR-2026-12-29): the library verifies the join text in both modes: a text of another
// signer is refused, and an expired text is refused with its end (not "no class token").
func TestJoinTextChecked(t *testing.T) {
	node, _, _ := sign.GenerateEd25519()
	m := &signv1.Manifest{NetworkId: "net_1", Nodes: []*signv1.ManifestNode{{Id: "nod_1",
		Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: node.Public().Key}}}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, node)
	if err != nil {
		t.Fatal(err)
	}
	fp := manifest.Fingerprint(v1)
	chain, err := manifest.New(v1, fp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	end := now.Add(-time.Hour).UTC().Truncate(time.Second)
	desc := func(by sign.Signer, expires time.Time, token, class string) *signv1.SignedDescriptor {
		t.Helper()
		sd, err := joindesc.Make(joindesc.Params{NetworkName: "home", Fingerprint: fp, Endpoints: []string{
			"https://192.0.2.1:4242"}, Token: token, Expires: expires, IssuerNodeID: "nod_1", WorkloadClass: class}, by, nil)
		if err != nil {
			t.Fatal(err)
		}
		return sd
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("eyJ.k8s.token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other, _, _ := sign.GenerateEd25519()
	for _, c := range []struct {
		name  string
		sd    *signv1.SignedDescriptor
		cfg   Config
		want  string // empty: no error
		token string
	}{
		{"ServiceAccount, valid", desc(node, now.Add(time.Hour), "", "app"), Config{K8sTokenFile: tokenFile}, "", ""},
		{"ServiceAccount, expired", desc(node, end, "", "app"), Config{K8sTokenFile: tokenFile},
			end.Format(time.RFC3339), ""},
		{"ServiceAccount, other signer", desc(other, now.Add(time.Hour), "", "app"), Config{K8sTokenFile: tokenFile},
			"not valid", ""},
		{"class token, valid", desc(node, now.Add(time.Hour), "mgw_x", ""), Config{}, "", "mgw_x"},
		{"class token, expired", desc(node, end, "mgw_x", ""), Config{}, end.Format(time.RFC3339), ""},
		{"class token of the configuration, expired text", desc(node, end, "", ""), Config{Token: "mgw_y"},
			end.Format(time.RFC3339), ""},
	} {
		in := &Instance{sd: c.sd, cfg: c.cfg, now: func() time.Time { return now }}
		classToken, k8sToken, err := in.credential(chain)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		case c.want == "" && c.token != "" && classToken != c.token:
			t.Errorf("%s: the class token %q", c.name, classToken)
		case c.want == "" && c.cfg.K8sTokenFile != "" && k8sToken != "eyJ.k8s.token":
			t.Errorf("%s: the ServiceAccount token %q", c.name, k8sToken)
		}
	}
}

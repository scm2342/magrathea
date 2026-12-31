//go:build !magrathea_agent

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestK8sSidecarBlock (plan 66 §6): admin k8s service show prints the block of the verifying sidecar with the values
// of the Service when its namespace entry permits the identity, and the Deployment of
// doc/admin/kubernetes-caller-identity.md has the same block.
func TestK8sSidecarBlock(t *testing.T) {
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod",
		ProxyNamespace: "magrathea-system"}}
	pub := func(state string) *apiv1.K8SPublication {
		return &apiv1.K8SPublication{Publication: &raftv1.PublishService{Namespace: "tools", Service: "gitlab",
			Ports: []*raftv1.K8SPort{{Protocol: "TCP", Port: 443}}}, Identity: state, IdentityWaits: "gate"}
	}
	fp := bytes.Repeat([]byte{0xab}, 32)
	for _, state := range []string{"active", "waits"} {
		var b bytes.Buffer
		k8sPublicationText(&b, k, pub(state), fp)
		for _, want := range []string{"Sidecar of the backend", "-listen=:8443", "-network=" + hex.EncodeToString(fp) + "\n",
			"-service=gitlab.tools.prod\n", "the field service gitlab.tools.prod", "restartPolicy: Always"} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s: no %q:\n%s", state, want, b.String())
			}
		}
		// S-520: the pin and the field service are literal in the pod template. Only the chain comes from the
		// ConfigMap: a person who can write the ConfigMap must not set the pin that verifies it.
		for _, bad := range []string{"configMapKeyRef", "MAGRATHEA_NETWORK", "MAGRATHEA_SERVICE", "key: network",
			"key: service."} {
			if strings.Contains(b.String(), bad) {
				t.Errorf("%s: the block has %q:\n%s", state, bad, b.String())
			}
		}
	}
	// Without the agent socket, the CLI has no checked fingerprint: a placeholder and a note, not an empty pin.
	var b bytes.Buffer
	k8sPublicationText(&b, k, pub("active"), nil)
	if out := b.String(); !strings.Contains(out, "-network=<fingerprint>\n") ||
		!strings.Contains(out, "magrathea admin k8s cluster show") {
		t.Errorf("no fingerprint:\n%s", b.String())
	}
	b.Reset()
	k8sPublicationText(&b, k, pub("off"), fp)
	if strings.Contains(b.String(), "Sidecar") {
		t.Errorf("off:\n%s", b.String())
	}
	// The documentation has the same block (the version as a placeholder).
	doc, err := os.ReadFile("../../doc/admin/kubernetes-caller-identity.md")
	if err != nil {
		t.Fatal(err)
	}
	b.Reset()
	k8sSidecarBlock(&b, "<version>", pub("active").GetPublication(), "prod", nil)
	block := b.String()
	n := 0
	for _, line := range strings.Split(block, "\n") {
		if !strings.HasPrefix(line, "      ") { // the title and the notes are not YAML
			continue
		}
		n++
		if !strings.Contains(string(doc), line+"\n") {
			t.Errorf("doc/admin/kubernetes-caller-identity.md has not the line %q of the block", line)
		}
	}
	if n < 35 {
		t.Errorf("the block has %d lines of YAML", n)
	}
	if strings.Contains(string(doc), "configMapKeyRef") {
		t.Error("doc/admin/kubernetes-caller-identity.md takes a value from a ConfigMap into the environment (S-520)")
	}
}

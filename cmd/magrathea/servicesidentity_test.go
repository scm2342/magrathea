package main

import (
	"bytes"
	"strings"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestServicesIdentity (plan 71 §6, plan 74 step d): the values for the reader have the name with the host, the chain
// file and the destinations of the ports with the identity: a signed backend, and a unix socket with the sender.
func TestServicesIdentity(t *testing.T) {
	m := &localv1.ListServicesResponse{NetworkFingerprint: "ab12", IdentityChain: "/var/lib/magrathea-identity/chain",
		Services: []*localv1.LocalService{
			{Name: "gitlab", IdentityName: "gitlab.web1", SignedService: "gitlab.web1", Ports: []*localv1.LocalServicePort{
				{Port: 9443, Backend: "unix:/run/app/s.sock", Unix: true, OwnerUid: 1000},
				{Port: 443, Backend: "signed:127.0.0.1:8080", Signed: true, SignedState: "ready"},
				{Port: 22, Backend: "127.0.0.1:22"},
				{Port: 80, Backend: "signed:[::1]:8081", Signed: true, SignedState: "waits: statement"}}},
			{Name: "wiki", SignedService: "wiki.web1", Ports: []*localv1.LocalServicePort{{Port: 443, Backend: "127.0.0.1:1"}}},
			{Name: "chat", IdentityName: "chat.web1", Ports: []*localv1.LocalServicePort{
				{Port: 443, Backend: "unix:/run/chat/s.sock", Unix: true}}},
			{Name: "old", Ports: []*localv1.LocalServicePort{{Port: 443, Backend: "signed:127.0.0.1:2", Signed: true}}}}}
	p, err := policyOf(m, "gitlab")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	p.print(&b)
	for _, want := range []string{"ab12", "gitlab.web1", "/var/lib/magrathea-identity/chain",
		"127.0.0.1:8080 (port 443 of the service; identity: ready)", "[::1]:8081 (port 80 of the service; identity: waits: statement)",
		"start        the backend sets it: the time after it opened its port",
		"unix:/run/app/s.sock (port 9443 of the service; the sender: the user magrathea-services)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "127.0.0.1:22") {
		t.Errorf("a port without the identity:\n%s", b.String())
	}
	// A service with only unix sockets: the values without the chain, without a gate of the signed identity.
	if p, err := policyOf(m, "chat"); err != nil || p.Service != "chat.web1" || len(p.Ports) != 1 {
		t.Errorf("chat: %+v %v", p, err)
	}
	for name, want := range map[string]string{"wiki": "unix:<path> or signed:", "old": "older release", "x": "no service x"} {
		if _, err := policyOf(m, name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSignedBackendNote (S-617): the note of the form signed: names the limit that the signature does not remove.
func TestSignedBackendNote(t *testing.T) {
	for _, want := range []string{"must verify the signature", "can take the port", "unix socket"} {
		if !strings.Contains(signedBackendNote, want) {
			t.Errorf("no %q in: %s", want, signedBackendNote)
		}
	}
}

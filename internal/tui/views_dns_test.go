package tui

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestStatusDNSFull (plan 31, question 170): the mode full (for example with an exit node) is not "off".
func TestStatusDNSFull(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true}}
	f.dns = &localv1.LocalDNS{Mode: "full", Zone: "home.internal", Names: 3,
		Reason: "an exit node is in use: all names go to dns.servers (exit.dns)", Resolved: true, ResolvedDetail: "ok"}
	m := start(t, f)
	got := strings.Join(m.deviceView(), "\n")
	if strings.Contains(got, "off:") || !strings.Contains(got, "full, zone home.internal") ||
		!strings.Contains(got, "an exit node is in use") {
		t.Errorf("status:\n%s", got)
	}
}

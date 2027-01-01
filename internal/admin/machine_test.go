package admin

import (
	"bytes"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
)

// TestMachineTokens (plan 79 §4.1): the admin client reads the token of each kind by its prefix; a token of one kind is
// not a token of the other kind.
func TestMachineTokens(t *testing.T) {
	seed, _, err := NewMachineSeed()
	if err != nil {
		t.Fatal(err)
	}
	fp := bytes.Repeat([]byte{1}, 32)
	targets := []*apiv1.ProposerTarget{{NodeId: "nod_x", Base: "https://a:1", Pins: [][]byte{fp}}}
	prp, _ := ids.New(ids.Proposer, time.Now())
	gtk, _ := ids.New(ids.Gatekeeper, time.Now())
	p, err := EncodeProposerToken(&apiv1.ProposerToken{Version: 1, NetworkId: "net_x", NetworkFingerprint: fp,
		Targets: targets, ProposerId: prp, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	g, err := EncodeGatekeeperToken(&apiv1.GatekeeperToken{Version: 1, NetworkId: "net_x", NetworkFingerprint: fp,
		Targets: targets, GatekeeperId: gtk, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p, "MGP1:") || !strings.HasPrefix(g, "MGK1:") {
		t.Fatalf("the prefixes: %s %s", p[:5], g[:5])
	}
	if k, m, err := ParseMachineToken(p); err != nil || k != machine.Proposer ||
		m.(*apiv1.ProposerToken).GetProposerId() != prp {
		t.Errorf("the proposer token: %v %v %v", k, m, err)
	}
	if k, m, err := ParseMachineToken(g); err != nil || k != machine.Gatekeeper ||
		m.(*apiv1.GatekeeperToken).GetGatekeeperId() != gtk {
		t.Errorf("the gatekeeper token: %v %v %v", k, m, err)
	}
	if _, err := ParseProposerToken(g); err == nil {
		t.Error("a gatekeeper token read as a proposer token")
	}
	if _, err := ParseGatekeeperToken(p); err == nil {
		t.Error("a proposer token read as a gatekeeper token")
	}
	// A token of the gatekeeper prefix with the ID of a proposer is not complete.
	bad, _ := EncodeGatekeeperToken(&apiv1.GatekeeperToken{Version: 1, NetworkId: "net_x", NetworkFingerprint: fp,
		Targets: targets, GatekeeperId: prp, Seed: seed})
	if _, _, err := ParseMachineToken(bad); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Errorf("a gatekeeper token with a proposer ID: %v", err)
	}
	if _, _, err := ParseMachineToken("hello"); err == nil {
		t.Error("a text without a prefix")
	}
}

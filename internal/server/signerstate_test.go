package server

import (
	"context"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestSignerStateAndOneVoter (S-08 and S-18, ADR-0057): the version report carries the state of the guard of the
// signer, and the list of the nodes warns about a signer that refuses and about one voter (the entitlements have no
// effect).
func TestSignerStateAndOneVoter(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	state := "signer: refused: the signer has no network fingerprint"
	e.srv.cfg.SignerState = func(context.Context) (string, error) { return state, nil }
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := e.state.QueryRow(`SELECT signer_state FROM node_versions WHERE node_id = ?`, e.net.NodeID).Scan(&stored); err != nil ||
		stored != state {
		t.Fatalf("the stored state: %q %v", stored, err)
	}
	nodes := func() []*apiv1.ServerNode {
		t.Helper()
		var n apiv1.ServerNode
		n.Name = "n1"
		if err := e.state.QueryRow(`SELECT signer_state FROM node_versions WHERE node_id = ?`, e.net.NodeID).
			Scan(&n.SignerState); err != nil {
			t.Fatal(err)
		}
		return []*apiv1.ServerNode{&n}
	}
	w := strings.Join(signerWarnings(nodes(), 1), "\n")
	if !strings.Contains(w, "refuses certificates") || !strings.Contains(w, "no network fingerprint") {
		t.Errorf("no warning of the signer: %q", w)
	}
	if !strings.Contains(w, "entitlements have no effect") {
		t.Errorf("no warning of one voter: %q", w)
	}
	if w := strings.Join(signerWarnings(nodes(), 3), "\n"); strings.Contains(w, "no effect") {
		t.Errorf("a warning with 3 voters: %q", w)
	}
	// The signer can issue again: the next report clears it.
	state = ""
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(signerWarnings(nodes(), 3), "\n"); strings.Contains(w, "refuses certificates") {
		t.Errorf("a warning after the repair: %q", w)
	}
}

// TestLongVerificationCode (S-17): after the gate of release 0.24, the verification code has 8 digits; before it, 6.
func TestLongVerificationCode(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	short := e.enroll(e.makeUserToken(owner, user, "approval"), "phone")
	if c := short.resp.GetVerificationCode(); len(c) != 7 {
		t.Errorf("before the gate: %q", c)
	}
	if err := e.srv.ReportVersion(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	long := e.enroll(e.makeUserToken(owner, user, "approval"), "tablet")
	if c := long.resp.GetVerificationCode(); len(c) != 9 || c[4] != '-' {
		t.Errorf("after the gate: %q", c)
	}
}

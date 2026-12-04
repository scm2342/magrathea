package admin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// assertion answers the options of an approval challenge as a browser does, and makes the PasskeyAssertion of the
// response (as the web GUI does).
func (k *softKey) assertion(t *testing.T, challenge []byte) *raftv1.PasskeyAssertion {
	t.Helper()
	opts, _ := json.Marshal(map[string]any{"challenge": b64.EncodeToString(challenge), "rpId": "localhost"})
	var r struct {
		RawID    string `json:"rawId"`
		Response struct {
			AuthenticatorData, ClientDataJSON, Signature string
		} `json:"response"`
	}
	if err := json.Unmarshal(k.get(t, opts, guiOrigin), &r); err != nil {
		t.Fatal(err)
	}
	dec := func(s string) []byte { b, _ := b64.DecodeString(s); return b }
	return &raftv1.PasskeyAssertion{CredentialId: dec(r.RawID), AuthenticatorData: dec(r.Response.AuthenticatorData),
		ClientDataJson: dec(r.Response.ClientDataJSON), Signature: dec(r.Response.Signature)}
}

// TestPasskeyInApproval (F21 of the security review of 0.11.0, question 150): with the policy webauthn-high, a high
// change needs a passkey assertion over the approval of its author; the node and the state machine check it with the
// public key of the passkey (in plain text in the state since 0.14).
func TestPasskeyInApproval(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	_, bobID := invite(t, c, "bob")
	key := newSoftKey(t)
	if err := key.register(t, c, "key"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(&raftv1.SetStepUpCritical{Policy: "webauthn-high"})); err != nil {
		t.Fatalf("the policy webauthn-high: %v", err)
	}
	p, err := c.Prepare(ctx, Op(&raftv1.SetUserState{UserId: bobID, State: "disabled"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Submit(ctx); err == nil || !strings.Contains(err.Error(), "passkey") {
		t.Fatalf("a high change without a passkey: %v", err)
	}
	q, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Submit(ctx, key.assertion(t, q.Challenge())); err != nil {
		t.Fatalf("a high change with the passkey: %v", err)
	}
}

// TestPasskeyPropose (a report of the owner, 2026-12-02): under the policy webauthn-high, Client.Submit (the CLI, no
// passkey) proposes a high change instead of a refused approval; the author approves it with the passkey (the GUI).
func TestPasskeyPropose(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	_, bobID := invite(t, c, "bob")
	key := newSoftKey(t)
	if err := key.register(t, c, "key"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(&raftv1.SetStepUpCritical{Policy: "webauthn-high"})); err != nil {
		t.Fatalf("the policy webauthn-high: %v", err)
	}
	_, err := c.Submit(ctx, Op(&raftv1.SetUserState{UserId: bobID, State: "disabled"}))
	var pe *PasskeyProposedError
	if !errors.As(err, &pe) || pe.Policy != "webauthn-high" || !strings.Contains(err.Error(), "magrathea gui") {
		t.Fatalf("a high change without a passkey: %v", err)
	}
	d, err := c.PrepareDecision(ctx, pe.ID, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Submit(ctx, key.assertion(t, d.Challenge())); err != nil {
		t.Fatalf("the approval with the passkey: %v", err)
	}
	g, err := c.ChangeSet(ctx, pe.ID)
	if err != nil || g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("the change set: %v %v", g.GetState(), err)
	}
}

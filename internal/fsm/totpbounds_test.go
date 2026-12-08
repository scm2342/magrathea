package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestTOTPStepBounds (S-178): only a credential node records the use of a credential; a step is at most 2 steps
// after the time of the seal; a step only for a TOTP credential, a recovery code only for a recovery credential; at
// most 100 steps in one command.
func TestTOTPStepBounds(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	var totp, rec string
	_ = n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'totp'`).Scan(&totp)
	_ = n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'recovery'`).Scan(&rec)
	node := n.nodeID()
	n.exec(`UPDATE nodes SET credentials = 1 WHERE id = ?`, node)
	plain := n.extraNode("nod_pln01", "10.87.0.244")
	record := func(by sign.Signer, signer string, steps ...*raftv1.TotpStep) []byte {
		return n.nodeCommand(by, signer, raftv1.CommandType_COMMAND_TYPE_RECORD_TOTP_STEPS,
			&raftv1.RecordTOTPSteps{Steps: steps})
	}
	now := uint64(n.now / 30_000)
	wantReject(t, n.apply(record(n.f.node, node, &raftv1.TotpStep{CredentialId: totp, Step: 1 << 62})),
		"after the time of the seal")
	wantReject(t, n.apply(record(plain, "nod_pln01", &raftv1.TotpStep{CredentialId: totp, Step: now})),
		"only a credential node")
	wantReject(t, n.apply(record(n.f.node, node, &raftv1.TotpStep{CredentialId: totp, UsedRecoveryCode: 1})),
		"not a recovery")
	wantReject(t, n.apply(record(n.f.node, node, &raftv1.TotpStep{CredentialId: rec, Step: now})), "not a TOTP")
	many := make([]*raftv1.TotpStep, 101)
	for i := range many {
		many[i] = &raftv1.TotpStep{CredentialId: totp, Step: now}
	}
	wantReject(t, n.apply(record(n.f.node, node, many...)), "steps in one command")
	mustApply(t, n.apply(record(n.f.node, node, &raftv1.TotpStep{CredentialId: totp, Step: now + 1},
		&raftv1.TotpStep{CredentialId: rec, UsedRecoveryCode: 2}, &raftv1.TotpStep{CredentialId: "crd_gone", Step: now})))
}

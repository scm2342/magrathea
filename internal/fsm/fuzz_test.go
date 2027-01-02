package fsm

import (
	"errors"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// FuzzApply (plan 30, the process of release 0.13): the state machine is total (F15). Each entry is applied or
// rejected; only a feature that this binary does not know stops it (ErrUnknownCommand), never an error of the entry,
// never a panic. The input reaches the handlers: kind 0 is an Operation in a change set of the owner (signed,
// self-approved, with the effects of the preview); each other kind is the payload of that command type (and a
// version) with the signature of the node.
func FuzzApply(f *testing.F) {
	n := newAdminNet(f)
	n.enableAll()
	node := n.f.manifest.GetNodes()[0].GetId()
	g := n.group("fuzz")
	for _, op := range ops(g, &raftv1.SetPolicy{Text: "allow from group:fuzz to any tcp/22\n"},
		&raftv1.SetUserState{UserId: n.owner.user, State: "active"}, n.token("t", "user", n.owner.user, "auto", 1),
		&raftv1.RenameDevice{DeviceId: n.owner.device, Name: "x"}) {
		b, _ := proto.Marshal(op)
		f.Add(uint8(0), uint8(1), b)
	}
	for _, p := range []proto.Message{&raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "1", Features: []string{"cmd/2/2"}},
		&raftv1.RecordAuditEvents{Events: []*raftv1.AuditEvent{{Id: "aud_x", NodeId: node, TimeMs: 1, Action: "a"}}},
		&raftv1.LeaseIPPool{}, &raftv1.RecordTOTPSteps{}, &raftv1.ContinueRollout{StartIndex: 1 << 63}} {
		b, _ := proto.Marshal(p)
		for t := uint8(1); t <= 25; t++ {
			f.Add(t, uint8(1), b)
		}
	}
	// Plan 77 §4.4: START_IDENTITY_EPOCH (the state machine checks the condition with the state).
	if b, err := proto.Marshal(&raftv1.StartIdentityEpoch{Group: "fuzz", TimeMs: n.now}); err == nil {
		f.Add(uint8(raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH), uint8(1), b)
	}
	// Plan 79 §4.7: the operations of a gatekeeper (a valid creation of the group fuzz, and the others on its ID).
	gk := newID(f, ids.Gatekeeper, n.f.now)
	gkKey, _, _ := sign.GenerateEd25519()
	for _, op := range ops(&raftv1.CreateGatekeeper{Id: gk, Name: "fuzz", PublicKey: gkKey.Public().Key,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id, Mode: "required",
			ExpiresMs: n.now + 86400_000}},
		&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id,
			Mode: "verdict", Presence: true, ExpiresMs: n.now + 3600_000}},
		&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: make([]byte, 32)}, &raftv1.PauseGatekeeper{GatekeeperId: gk},
		&raftv1.ResumeGatekeeper{GatekeeperId: gk}, &raftv1.RevokeGatekeeper{GatekeeperId: gk},
		&raftv1.ExemptDevice{DeviceId: n.owner.device, Reason: "repair"}, &raftv1.ExemptDevice{DeviceId: n.owner.device, End: true},
		&raftv1.DecideGatekeeperHold{GatekeeperId: gk, Apply: true}, &raftv1.DecideGatekeeperHold{GatekeeperId: gk}) {
		b, _ := proto.Marshal(op)
		f.Add(uint8(0), uint8(1), b)
	}
	// Plan 79 §4.3: a batch of verdicts of this gatekeeper, signed with its key.
	if s, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, &signv1.GatekeeperVerdictBatch{Version: 1,
		NetworkId: n.f.payload.GetNetworkId(), GatekeeperId: gk, TimeMs: n.now, Verdicts: []*signv1.GatekeeperVerdict{
			{DeviceId: n.owner.device, State: "restrict", Reason: "no-agent"}}}, gkKey); err == nil {
		b, _ := proto.Marshal(&raftv1.GatekeeperVerdicts{Batch: s})
		f.Add(uint8(raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS), uint8(1), b)
	}
	// Plan 79 §4.11: a statement of the voter on the key of the owner device.
	if st, err := sign.SignMessage(sign.PurposeDeviceKey, &signv1.DeviceKeyStatement{Version: 1,
		NetworkId: n.f.payload.GetNetworkId(), DeviceId: n.owner.device, SigningPubkey: n.owner.key.Public().Key,
		VoterId: node, TimeMs: n.now, ValidUntilMs: n.now + 3600_000}, n.f.node); err == nil {
		b, _ := proto.Marshal(&raftv1.SignEntitlements{DeviceKeys: []*signv1.Signed{st}})
		f.Add(uint8(raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS), uint8(1), b)
	}
	index := n.index
	f.Fuzz(func(t *testing.T, kind, version uint8, data []byte) {
		n.t = t // the helpers of the net report to this iteration
		var entry []byte
		if kind == 0 {
			op := &raftv1.Operation{}
			if proto.Unmarshal(data, op) != nil {
				return
			}
			list := []*raftv1.Operation{op}
			rv, err := Preview(ctx, n.db, n.owner.user, list, n.now)
			if err != nil {
				var pe *PreviewError
				if !errors.As(err, &pe) {
					t.Fatalf("preview: an error that is not a rejection: %v", err)
				}
				return
			}
			h := rv.Effects.Hash()
			entry = n.changeSetV2(n.owner, list, v2{stepUp: true, effects: h[:]})
		} else {
			s, err := sign.Sign(sign.PurposeRaftCommand, data, n.f.node)
			if err != nil {
				t.Fatal(err)
			}
			entry, _ = proto.Marshal(&raftv1.Envelope{Version: uint32(version), Type: raftv1.CommandType(kind),
				Payload: data, Signer: node, Signatures: s.GetSignatures()})
		}
		entry = n.seal(entry) // the seal of the node (F08): else the state machine refuses each entry at once
		index++
		n.index = index
		if _, err := n.m.Apply(ctx, index, 1, entry); err != nil && !errors.Is(err, ErrUnknownCommand) {
			t.Fatalf("Apply: %v (kind %d)", err, kind)
		}
	})
}

// FuzzApplyEntry: an arbitrary entry (the raw bytes) on an initialized network never panics. It is applied,
// rejected, or stops the node only as an unknown command.
func FuzzApplyEntry(f *testing.F) {
	n := newAdminNet(f)
	f.Add(n.enroll("token value", "laptop", nil))
	f.Add(n.changeSet(n.owner, ops(n.group("eng"), &raftv1.SetPolicy{Text: "allow from group:eng to any tcp/22\n"}), nil))
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x01, 0x10, 0x07})
	f.Fuzz(func(t *testing.T, entry []byte) {
		n.index++
		res, err := n.m.Apply(ctx, n.index, 1, entry)
		if err != nil && !errors.Is(err, ErrUnknownCommand) {
			t.Fatalf("Apply: %v", err)
		}
		if err == nil && res.Skipped {
			t.Fatal("new index skipped")
		}
	})
}

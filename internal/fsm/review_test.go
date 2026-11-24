package fsm

import (
	"errors"
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestRiskClasses: the risk class of operations and effects (plans/19), through Preview, which changes nothing.
func TestRiskClasses(t *testing.T) {
	n := newAdminNet(t)
	owner := n.owner.user
	login := n.f.payload.GetOwner().GetLogin()
	// 12 service devices of a profile with an automatic token, so that the network has 14 hosts.
	prf := n.profile("srv")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("srv token", "profile", prf.Id, "auto", 0)), nil)))
	var devices []string
	for i := 0; i < 12; i++ {
		mustApply(t, n.apply(n.enroll("srv token", fmt.Sprintf("web%d", i), func(p *raftv1.EnrollDevice) {
			devices = append(devices, p.DeviceId)
		})))
	}
	revoke := func(k int) []*raftv1.Operation {
		var out []any
		for _, d := range devices[:k] {
			out = append(out, &raftv1.SetDeviceState{DeviceId: d, State: "revoked"})
		}
		return ops(out...)
	}
	newUser := func(roles ...string) *raftv1.CreateUser {
		return &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "bob", DisplayName: "Bob", Roles: roles}
	}
	before := n.revision()
	for name, tc := range map[string]struct {
		ops  []*raftv1.Operation
		want Risk
	}{
		"rename":                  {ops(&raftv1.RenameDevice{DeviceId: devices[0], Name: "web-a"}), RiskLow},
		"group":                   {ops(n.group("ops")), RiskLow},
		"own single-use token":    {ops(n.token("x1", "user", owner, "auto", 1)), RiskLow},
		"profile token, holding":  {ops(n.token("x2", "profile", prf.Id, "holding", 1)), RiskMedium},
		"profile token, auto, 0":  {ops(n.token("x3", "profile", prf.Id, "auto", 0)), RiskHigh},
		"user without roles":      {ops(newUser()), RiskMedium},
		"user with roles":         {ops(newUser("admin")), RiskCritical},
		"roles":                   {ops(&raftv1.SetUserRoles{UserId: owner, Roles: []string{"owner", "admin"}}), RiskCritical},
		"one revocation":          {revoke(1), RiskMedium},
		"five revocations":        {revoke(5), RiskHigh},
		"policy, one host":        {ops(&raftv1.SetPolicy{Text: fmt.Sprintf("allow from user:%s to device:web0 icmp\n", login)}), RiskMedium},
		"policy, all hosts":       {ops(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"}), RiskHigh},
		"policy, same as current": {ops(&raftv1.SetPolicy{Text: ""}), RiskLow},
	} {
		rv, err := Preview(ctx, n.db, owner, tc.ops, n.f.now.UnixMilli())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if rv.Risk != tc.want {
			t.Errorf("%s: risk %v, want %v (effects: %v)", name, rv.Risk, tc.want, rv.Effects.Summary())
		}
	}
	if n.revision() != before {
		t.Error("Preview changed the state")
	}
	// A wider policy, then a narrower one: removed grants only, low.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"}), nil)))
	rv, err := Preview(ctx, n.db, owner, ops(&raftv1.SetPolicy{Text: ""}), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskLow || len(rv.Effects.Removed) == 0 {
		t.Errorf("narrower policy: %v %v", rv, err)
	}
	// The FSM would reject: the reason.
	_, err = Preview(ctx, n.db, owner, ops(&raftv1.RenameDevice{DeviceId: "dev_unknown", Name: "x"}), n.f.now.UnixMilli())
	var pe *PreviewError
	if !errors.As(err, &pe) || !errors.Is(err, ErrPreview) {
		t.Errorf("rejected preview: %v", err)
	}
}

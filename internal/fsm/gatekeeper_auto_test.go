package fsm

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// scimNet is a gatekeeper of the group staff, which an IdP manages through SCIM: users[i] is an OIDC user with the
// active device devices[i], not in the group.
type scimNet struct {
	*gkNet
	idp, staff, scimGroup string
	users, devices        []string
	gk                    string
	key                   sign.Signer
	requests              int
}

func newScimNet(t *testing.T, count int, edit func(*raftv1.GatekeeperSettings)) *scimNet {
	t.Helper()
	n := &scimNet{gkNet: newGkNet(t)}
	n.webhook()
	n.idp = newID(t, ids.Idp, n.f.now)
	g := n.group("staff")
	n.staff = g.Id
	mustApply(t, n.apply(n.cs(ops(&raftv1.PutIdp{Id: n.idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "oid",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, g,
		&raftv1.SetGroupIdp{GroupId: g.Id, IdpId: n.idp, IdpValue: "Staff"}))))
	n.devices = n.fleet(count)
	n.exec(`DELETE FROM device_groups WHERE device_id <> ?`, n.carol.device)
	for i, d := range n.devices {
		u := fmt.Sprintf("usr_%026d", i)
		n.users = append(n.users, u)
		n.exec(`INSERT INTO users (id, network_id, login, display_name, kind, state, created_ms, idp_id, idp_key)
			SELECT ?1, id, ?2, ?2, 'oidc', 'active', 1, ?3, ?2 FROM networks`, u, fmt.Sprintf("u%d", i), n.idp)
		n.exec(`UPDATE devices SET owner_user_id = ? WHERE id = ?`, u, d)
	}
	n.scimGroup = newID(t, ids.ScimGroup, n.f.now)
	n.scim(&raftv1.ScimGroupChange{GroupId: n.scimGroup, Create: true, DisplayName: "Staff"})
	s := n.settings(n.staff)
	s.Mode, s.FreshMs, s.GraceMs = "required", 3600_000, 86400_000
	if edit != nil {
		edit(s)
	}
	n.gk, n.key = n.createGatekeeper("wonko", s)
	return n
}

// scim applies a change of the SCIM group through the command of the node.
func (n *scimNet) scim(g *raftv1.ScimGroupChange) {
	n.t.Helper()
	n.requests++
	mustApply(n.t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_APPLY_SCIM,
		&raftv1.ApplyScim{IdpId: n.idp, RequestId: fmt.Sprintf("auto-%d", n.requests), TimeMs: n.now,
			Change: &raftv1.ApplyScim_Group{Group: g}})))
}

func (n *scimNet) add(users ...string) {
	n.t.Helper()
	n.scim(&raftv1.ScimGroupChange{GroupId: n.scimGroup, AddMembers: users})
}

func (n *scimNet) remove(users ...string) {
	n.t.Helper()
	n.scim(&raftv1.ScimGroupChange{GroupId: n.scimGroup, RemoveMembers: users})
}

func (n *scimNet) restrictedOf(devs []string) int {
	c := 0
	for _, d := range devs {
		if n.isRestricted(d) {
			c++
		}
	}
	return c
}

// TestGatekeeperScimMass (S-685, SR-2027-01-02): a SCIM change that puts more devices into a required scope than the
// limits of the brake permit stops the mode required, with the audit lines and the alert of a broken watcher, and
// restricts no device. The resume restricts none of them at once either: each one has the full deadline.
func TestGatekeeperScimMass(t *testing.T) {
	n := newScimNet(t, 20, nil)
	n.add(n.users...)
	if c := n.restrictedOf(n.devices); c != 0 {
		t.Errorf("%d of 20 devices are restricted", c)
	}
	if braked, stopped := n.braked(n.gk); !braked || !stopped || n.events(EventGatekeeperBrake) != 1 ||
		n.events(EventGatekeeperRestricted) != 0 {
		t.Errorf("braked %v, stopped %v, %d alerts, %d events", braked, stopped, n.events(EventGatekeeperBrake),
			n.events(EventGatekeeperRestricted))
	}
	lines := strings.Join(n.auditLines(), "\n")
	if !strings.Contains(lines, auditGatekeeperStopped) || !strings.Contains(lines, auditGatekeeperBrake) {
		t.Errorf("the audit lines:\n%s", lines)
	}
	var details string
	_ = n.db.QueryRow(`SELECT details FROM audit_events WHERE action = ?`, auditGatekeeperBrake).Scan(&details)
	if !strings.Contains(details, `"entered":20`) {
		t.Errorf("the details of the brake do not say how many devices entered: %s", details)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.DecideGatekeeperHold{GatekeeperId: n.gk}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: n.gk}))))
	at := n.now
	n.step(at + 2*3600_000)
	if c := n.restrictedOf(n.devices); c != 0 || n.notice(n.devices[3]) == 0 {
		t.Errorf("after the resume: %d restricted devices, the notice %d", c, n.notice(n.devices[3]))
	}
	n.step(at + 27*3600_000) // after the deadline: missing, through the brake (10 in one hour)
	if c := n.restrictedOf(n.devices); c != 10 {
		t.Errorf("after the deadline: %d restricted devices, the limit of one hour is 10", c)
	}
}

// TestGatekeeperScimFew (S-685): a few devices that enter a required scope through SCIM stay restricted until their
// first ok; they count in the brake, and the webhook gets the events. More of them in the same hour reach the limit.
func TestGatekeeperScimFew(t *testing.T) {
	n := newScimNet(t, 30, func(s *raftv1.GatekeeperSettings) { s.BrakeCount = 4; s.BrakePercent = 0 })
	// Two members of a large scope first: with a few devices, half of the scope is a small limit.
	n.exec(`INSERT INTO device_groups SELECT id, ? FROM devices WHERE id IN (SELECT id FROM devices
		WHERE host_number >= 1000 ORDER BY id DESC LIMIT 20)`, n.staff)
	n.exec(`INSERT INTO gatekeeper_verdicts SELECT ?, id, 'ok', '', '', ?, 0, 'unchanged', 1 FROM devices
		WHERE host_number >= 1000 ORDER BY id DESC LIMIT 20`, n.gk, n.now)
	n.add(n.users[:3]...)
	if c := n.restrictedOf(n.devices); c != 3 || n.restricts(n.gk) != 3 || n.events(EventGatekeeperRestricted) != 1 {
		t.Fatalf("3 devices: %d restricted, the count %d, %d events", c, n.restricts(n.gk), n.events(EventGatekeeperRestricted))
	}
	if !slices.Contains(n.auditLines(), auditGatekeeperRestricted+" "+n.gk+" "+n.devices[0]) {
		t.Errorf("no audit line: %v", n.auditLines())
	}
	// The first ok ends it, with the event.
	mustApply(t, n.verdicts(n.gk, n.key, okV(n.devices[0])))
	if n.isRestricted(n.devices[0]) || n.events(EventGatekeeperReleased) != 1 ||
		n.result(n.gk, n.devices[0]) != machine.VerdictApplied {
		t.Errorf("the first ok: restricted %v, %d events, %s", n.isRestricted(n.devices[0]),
			n.events(EventGatekeeperReleased), n.result(n.gk, n.devices[0]))
	}
	// The same users again: no new cause.
	n.add(n.users[:3]...)
	if n.restricts(n.gk) != 3 {
		t.Errorf("a repeated change counts: %d", n.restricts(n.gk))
	}
	// A fourth device is at the limit; the fifth and the sixth go over it: the mode stops, all computed causes end.
	n.add(n.users[3])
	if n.restricts(n.gk) != 4 || !n.isRestricted(n.devices[3]) {
		t.Fatalf("the fourth device: %d", n.restricts(n.gk))
	}
	n.add(n.users[4], n.users[5])
	if braked, stopped := n.braked(n.gk); !braked || !stopped || n.restrictedOf(n.devices) != 0 {
		t.Errorf("over the limit: braked %v, stopped %v, %d restricted", braked, stopped, n.restrictedOf(n.devices))
	}
}

// TestGatekeeperScimRemoval (S-685): a SCIM change that removes a member ends the restriction of its devices at once,
// without a review: an audit line and the event, for the computed cause and for a row.
func TestGatekeeperScimRemoval(t *testing.T) {
	n := newScimNet(t, 8, nil)
	n.add(n.users[0])
	n.exec(`DELETE FROM gatekeeper_restricts`)
	n.add(n.users[1])
	n.exec(`DELETE FROM gatekeeper_restricts`)
	n.add(n.users[2])
	mustApply(t, n.verdicts(n.gk, n.key, restrictV(n.devices[1])))
	if n.restrictedOf(n.devices) != 3 || n.cause(n.gk, n.devices[1]) != causeVerdict {
		t.Fatalf("the restricted devices: %d, %q", n.restrictedOf(n.devices), n.cause(n.gk, n.devices[1]))
	}
	n.remove(n.users[:2]...)
	if n.restrictedOf(n.devices) != 1 || n.hasCause(n.gk, n.devices[1]) || n.events(EventGatekeeperReleased) != 1 {
		t.Errorf("after the removal: %d restricted, a row %v, %d events", n.restrictedOf(n.devices),
			n.hasCause(n.gk, n.devices[1]), n.events(EventGatekeeperReleased))
	}
	for _, d := range n.devices[:2] {
		if !slices.Contains(n.auditLines(), auditGatekeeperReleased+" "+n.gk+" "+d) {
			t.Errorf("no audit line for %s: %v", d, n.auditLines())
		}
	}
	// Back in the group: the waiting restrict restricts at once, and both count.
	n.exec(`DELETE FROM gatekeeper_restricts`)
	n.add(n.users[1])
	if !n.isRestricted(n.devices[1]) || n.restricts(n.gk) != 1 {
		t.Errorf("back in the scope: restricted %v, count %d", n.isRestricted(n.devices[1]), n.restricts(n.gk))
	}
}

// TestGatekeeperRuleEnter (S-685, question 664): the identity rules of a login have the same rule for the devices that
// exist; the device that joins with this login is a new join: it does not count, and it gets the join grace.
func TestGatekeeperRuleEnter(t *testing.T) {
	for _, grace := range []int64{0, 2 * 3600_000} {
		t.Run(fmt.Sprintf("join grace %d", grace), func(t *testing.T) {
			n := newScimNet(t, 1, func(s *raftv1.GatekeeperSettings) { s.JoinGraceMs = grace })
			o := n.oidcDevice("corp", "new-pc", func(o *raftv1.EnrollOidcDevice) {
				o.IdpId, o.IdpKey, o.UserId = n.idp, "u0", n.users[0]
				o.Proof = &raftv1.RecordIdpLogin{UserId: n.users[0], IdpId: n.idp, ClientKind: "browser", TimeMs: n.now,
					AuthAtMs: n.now, Rules: &raftv1.RuleGroups{IdpValues: []string{"Staff"}}}
			})
			mustApply(t, n.apply(n.enrollOidc(o)))
			joined := o.GetDevice().GetDeviceId()
			if !n.isRestricted(n.devices[0]) || n.restricts(n.gk) != 1 {
				t.Errorf("the old device: restricted %v, count %d", n.isRestricted(n.devices[0]), n.restricts(n.gk))
			}
			if got := n.isRestricted(joined); got != (grace == 0) {
				t.Errorf("the new device: restricted %v", got)
			}
		})
	}
}

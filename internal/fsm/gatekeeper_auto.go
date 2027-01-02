package fsm

// The automatic changes of a scope (plan 79 §4.5, S-685): SCIM, the identity rules of a login and the refresh of the
// accounts change the members of a group without a change set, so without the review of §4.4. When the group is the
// scope of a gatekeeper, the devices that get a cause in this way (the computed cause of the mode required) count in the
// brake, and too many of them stop the mode required, as a broken watcher. A device that leaves the scope loses its
// cause at once, with the audit line and the event.

import (
	"context"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/machine"
)

// autoScopes is the state of the gatekeepers before the first automatic change of a scope in an entry.
type autoScopes struct {
	networkID   string
	causes      map[string]bool // gatekeeperCauses
	gatekeepers []string        // whose scope changed
}

// scopeChange records the causes before an automatic change of the members of a group. Each write of user_groups outside
// a change set calls it first. Nothing happens when the group is no scope of a gatekeeper.
func (a *apply) scopeChange(ctx context.Context, groupID string) error {
	gks, err := column(ctx, a.tx, `SELECT id FROM gatekeepers WHERE scope_kind = 'group' AND scope_id = ?
		AND revoked_ms IS NULL ORDER BY id`, groupID)
	if err != nil || len(gks) == 0 {
		return err
	}
	if a.scopes == nil {
		s := &autoScopes{}
		if err := a.tx.QueryRowContext(ctx, `SELECT network_id FROM groups WHERE id = ?`, groupID).Scan(&s.networkID); err != nil {
			return err
		}
		if s.causes, err = gatekeeperCauses(ctx, a.tx, s.networkID); err != nil {
			return err
		}
		a.scopes = s
	}
	for _, g := range gks {
		if !slices.Contains(a.scopes.gatekeepers, g) {
			a.scopes.gatekeepers = append(a.scopes.gatekeepers, g)
		}
	}
	return nil
}

// settleScopes applies the rules of the automatic changes after the handler of the entry, with the time of the state.
func settleScopes(ctx context.Context, a *apply) error {
	s := a.scopes
	if s == nil {
		return nil
	}
	a.scopes = nil
	slices.Sort(s.gatekeepers)
	for _, id := range s.gatekeepers {
		g, err := loadGatekeeper(ctx, a.tx, s.networkID, id, "scope")
		if err != nil {
			return err
		}
		r := &verdictRun{a: a, net: s.networkID, g: g, now: a.hwm}
		if err := r.settleScope(ctx, s.causes); err != nil {
			return err
		}
	}
	return nil
}

func (r *verdictRun) settleScope(ctx context.Context, before map[string]bool) error {
	if err := r.leftScope(ctx); err != nil { // the rows of the devices that left
		return err
	}
	var done []string
	for _, o := range r.released {
		done = append(done, o.ID)
	}
	now, err := gatekeeperCauses(ctx, r.a.tx, r.net)
	if err != nil {
		return err
	}
	for _, dev := range r.newCauses(now, before) { // the computed causes of the devices that left
		if slices.Contains(done, dev) {
			continue
		}
		name, active, err := r.device(ctx, dev)
		if err != nil {
			return err
		}
		if !active {
			continue
		}
		r.released = append(r.released, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		if err := r.audit(ctx, auditGatekeeperReleased, dev, "", "", machine.VerdictOutsideScope); err != nil {
			return err
		}
	}
	// The devices that entered with a cause. A device that joined in this entry does not count (question 664), and a device
	// that is not active has no access to lose.
	var entered []WebhookObject
	for _, dev := range r.newCauses(before, now) {
		name, active, err := r.device(ctx, dev)
		if err != nil {
			return err
		}
		if active && dev != r.a.joined {
			entered = append(entered, WebhookObject{Type: "device", ID: dev, Name: name, Verified: true})
		}
	}
	if len(entered) == 0 {
		return r.events(ctx)
	}
	c, err := gatekeeperBrakeCounts(ctx, r.a.tx, r.net, r.g.id, r.now)
	if err != nil {
		return err
	}
	hour, window := brakeLimits(r.g, c.scope)
	if n := int64(len(entered)); c.hour+n > hour || c.window+n > window || c.network+n > networkBrakeLimit {
		// The stop of the mode required ends the computed causes: no device of this change is restricted.
		r.entered = n
		if err := r.hold(ctx, entered[0].ID, causeMissing, "", "", 0); err != nil {
			return err
		}
		return r.events(ctx)
	}
	for _, d := range entered {
		if _, err := r.exec(ctx, `INSERT INTO gatekeeper_restricts (gatekeeper_id, device_id, at_ms) VALUES (?, ?, ?)`, r.g.id,
			d.ID, r.now); err != nil {
			return err
		}
		if err := r.audit(ctx, auditGatekeeperRestricted, d.ID, causeMissing, "", machine.VerdictApplied); err != nil {
			return err
		}
	}
	r.restricted = append(r.restricted, entered...)
	return r.events(ctx)
}

// newCauses returns the devices of the gatekeeper that are in b and not in a, sorted.
func (r *verdictRun) newCauses(a, b map[string]bool) []string {
	var out []string
	for k := range b {
		if gk, dev, _ := strings.Cut(k, " "); gk == r.g.id && !a[k] {
			out = append(out, dev)
		}
	}
	slices.Sort(out)
	return out
}

func (r *verdictRun) device(ctx context.Context, dev string) (name string, active bool, err error) {
	err = r.a.tx.QueryRowContext(ctx, `SELECT name, state = 'active' FROM devices WHERE id = ?`, dev).Scan(&name, &active)
	return name, active, err
}

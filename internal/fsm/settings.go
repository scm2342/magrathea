package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// setSetting sets or removes the value and the rule of a client setting in one layer (plans/24, ADR-0017).
func (c *changeSet) setSetting(ctx context.Context, o *raftv1.SetSetting) error {
	if err := c.require(rolesAdmin, "SetSetting"); err != nil {
		return err
	}
	d := settings.Lookup(o.GetKey())
	if d == nil {
		return reject("unknown setting %q", o.GetKey())
	}
	if d.Since != "" { // a newer key (release 0.28): only when all server nodes know it
		if open, err := gateOpen(ctx, c.apply, d.Since); err != nil {
			return err
		} else if !open {
			return reject("the setting %q needs a newer Magrathea on all server nodes", o.GetKey())
		}
	}
	value := o.GetValue()
	if value != "" {
		var err error
		if value, err = d.Check(value); err != nil {
			return reject("%v", err)
		}
	}
	if err := d.CheckRule(o.GetRule()); err != nil {
		return reject("%v", err)
	}
	if o.GetKey() == "dns.search" && value != "" {
		if err := c.checkSearchDomains(ctx, value); err != nil {
			return err
		}
	}
	var target string
	switch o.GetLayer() {
	case settings.LayerNetwork:
		if o.GetTargetId() != "" {
			return reject("the layer network has no target")
		}
	case settings.LayerProfile:
		target = `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	case settings.LayerGroup:
		target = `SELECT 1 FROM groups WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	case settings.LayerDevice:
		target = `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`
	default:
		return reject("setting layer %q (network, profile, group or device)", o.GetLayer())
	}
	if target != "" {
		if ok, err := c.exists(ctx, target, o.GetTargetId(), c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("setting: no %s %q", o.GetLayer(), o.GetTargetId())
		}
	}
	if o.GetPriority() != 0 && o.GetLayer() != settings.LayerGroup {
		return reject("a priority only in the layer group")
	}
	if value == "" && o.GetRule() == "" {
		return c.exec(ctx, `DELETE FROM settings WHERE network_id = ? AND layer = ? AND target_id = ? AND key = ?`,
			c.net.id, o.GetLayer(), o.GetTargetId(), o.GetKey())
	}
	return c.exec(ctx, `INSERT INTO settings VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (network_id, layer, target_id, key) DO UPDATE SET value = excluded.value, rule = excluded.rule,
			priority = excluded.priority`, c.net.id, o.GetLayer(), o.GetTargetId(), o.GetKey(), value, o.GetRule(),
		o.GetPriority())
}

// settingBefore returns the entry of the layer as a SetSetting (without a value and a rule when there is none).
func settingBefore(ctx context.Context, q Querier, o *raftv1.SetSetting) (*raftv1.SetSetting, error) {
	old := &raftv1.SetSetting{Layer: o.GetLayer(), TargetId: o.GetTargetId(), Key: o.GetKey()}
	err := q.QueryRowContext(ctx, `SELECT value, rule, priority FROM settings WHERE layer = ? AND target_id = ? AND key = ?`,
		o.GetLayer(), o.GetTargetId(), o.GetKey()).Scan(&old.Value, &old.Rule, &old.Priority)
	if errors.Is(err, sql.ErrNoRows) {
		return old, nil
	}
	return old, err
}

// settingRisk is the risk class of a SetSetting (plans/11): locked, the mode full and the DNS servers: high.
func settingRisk(o *raftv1.SetSetting) Risk {
	if o.GetRule() == settings.Locked || o.GetKey() == "dns.servers" ||
		(o.GetKey() == "dns.mode" && settings.String(o.GetValue()) == "full") {
		return RiskHigh
	}
	return RiskMedium
}

// maxSettingWarnings limits the warnings of one kind in a review.
const maxSettingWarnings = 5

// settingWarnings returns the warnings of the review on settings (plans/24): conflicts in the profile/group layer
// (question 107), and devices in the DNS mode full that can not reach a DNS server in the overlay (question 108).
// Only for a change set that changes settings, exit offers, the policy, the groups and profiles of the devices
// (S-390: an exit mode through a group or a profile), exit nodes or routes (S-390: a gateway that can not be one).
func (c *changeSet) settingWarnings(ctx context.Context, ops []*raftv1.Operation, after *compiled) ([]string, error) {
	relevant := false
	var gateways []serveRole // S-390: the devices of the change set that become an exit node or a subnet gateway
	for _, op := range ops {
		switch o := op.GetOp().(type) {
		case *raftv1.Operation_SetSetting, *raftv1.Operation_SetExitOffer, *raftv1.Operation_SetPolicy,
			*raftv1.Operation_SetDeviceGroups, *raftv1.Operation_SetGroupMembers, *raftv1.Operation_PutProfile:
			relevant = true
		case *raftv1.Operation_PutExitNode:
			relevant = true
			if d := o.PutExitNode.GetDeviceId(); d != "" {
				gateways = append(gateways, serveRole{d, "an exit node"})
			}
		case *raftv1.Operation_PutRoute:
			relevant = true
			for _, g := range o.PutRoute.GetGateways() {
				if g.GetDeviceId() != "" {
					gateways = append(gateways, serveRole{g.GetDeviceId(), "a subnet gateway"})
				}
			}
		}
	}
	if !relevant {
		return nil, nil
	}
	src, err := statemodel.LoadSettings(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, err
	}
	profiles, err := statemodel.DeviceProfiles(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, err
	}
	byIP := map[netip.Addr]*policy.Host{}
	for i := range after.model.Hosts {
		h := &after.model.Hosts[i]
		if h.Operational {
			byIP[h.IP4], byIP[h.IP6] = h, h
		}
	}
	noExit, err := noExitDevices(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, err
	}
	var conflicts, dns, mac []string
	seen := map[string]bool{}
	for _, r := range gateways {
		sys := noExit[r.device]
		if !noServeSystems[sys] || seen[r.device+r.role] {
			continue
		}
		seen[r.device+r.role] = true
		name := r.device
		for _, h := range after.model.Hosts {
			if h.ID == r.device && h.Device != "" {
				name = h.Device
			}
		}
		mac = append(mac, fmt.Sprintf("device %s (%s): it can not be %s: %s forwards no traffic of other devices in "+
			"this release", name, sys, r.role, sys))
	}
	for _, h := range after.model.Hosts {
		if !h.Operational || h.Device == "" {
			continue
		}
		eff, cs := settings.Resolve(src.Entries(h.ID, profiles[h.ID], h.Groups))
		for _, x := range cs {
			if !seen[x] {
				seen[x] = true
				conflicts = append(conflicts, x+" (device "+h.Device+")")
			}
		}
		// Plan 51, question 405, plan 57 step h and plan 52 step h: macOS, OpenBSD, FreeBSD and Windows have no exit
		// node and no kill switch, and the DNS mode full covers only the zone.
		if sys := noExit[h.ID]; sys != "" {
			if m := settings.String(eff["exit.mode"].Value); m != "" && m != "off" {
				mac = append(mac, fmt.Sprintf("device %s (%s): exit.mode %s does not apply: %s has no exit node and "+
					"no kill switch in this release; its internet traffic does not go through an exit node", h.Device,
					sys, m, sys))
			}
			if settings.String(eff["dns.mode"].Value) == "full" {
				other := "the DNS of the host"
				if sys == "macOS" {
					other = "the DNS of the Mac"
				}
				mac = append(mac, fmt.Sprintf("device %s (%s): DNS mode full: only the names of the zone go to the "+
					"overlay DNS; the other names use %s", h.Device, sys, other))
			}
		}
		if settings.String(eff["dns.mode"].Value) != "full" {
			continue
		}
		servers := settings.Strings(eff["dns.servers"].Value)
		if len(servers) == 0 {
			dns = append(dns, "device "+h.Device+": DNS mode full without dns.servers")
			continue
		}
		for _, s := range servers {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			srv := byIP[a]
			if srv == nil {
				continue // not in the overlay (for example through the exit node)
			}
			if hc := after.out.Hosts[srv.ID]; hc == nil || (!hc.AdmitsPort(h, policy.ProtoUDP, 53) && !hc.AdmitsPort(h, policy.ProtoTCP, 53)) {
				dns = append(dns, fmt.Sprintf("device %s: DNS mode full, but no policy rule lets it reach the DNS server %s "+
					"(udp/53, tcp/53)", h.Device, s))
			}
		}
	}
	var out []string
	for _, part := range [][]string{conflicts, dns, mac} {
		if len(part) > maxSettingWarnings {
			part = append(part[:maxSettingWarnings:maxSettingWarnings], fmt.Sprintf("… and %d more", len(part)-maxSettingWarnings))
		}
		for _, w := range part {
			out = append(out, "setting "+w)
		}
	}
	return out, nil
}

// noExitSystems are the systems of the devices without an exit node and a kill switch (the prefix of
// Posture.platform, "<GOOS>/<arch>"), with their names in the warnings.
var noExitSystems = map[string]string{"darwin": "macOS", "openbsd": "OpenBSD", "freebsd": "FreeBSD", "windows": "Windows"}

// noServeSystems are the systems of noExitSystems that can not be an exit node or a subnet gateway (S-390; OpenBSD
// and FreeBSD can be a subnet gateway).
var noServeSystems = map[string]bool{"macOS": true, "Windows": true}

// serveRole is a device that a change set makes an exit node or a subnet gateway.
type serveRole struct{ device, role string }

// noExitDevices returns the devices whose last posture report names a system of noExitSystems, with the name of the
// system. The report comes from the device: only for the warnings of the review (ADR-0014).
func noExitDevices(ctx context.Context, q querier, networkID string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT device_id, posture FROM device_postures WHERE network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var b []byte
		if err := rows.Scan(&id, &b); err != nil {
			return nil, err
		}
		ps := &apiv1.Posture{}
		if proto.Unmarshal(b, ps) != nil {
			continue
		}
		if goos, _, ok := strings.Cut(ps.GetPlatform(), "/"); ok && noExitSystems[goos] != "" {
			out[id] = noExitSystems[goos]
		}
	}
	return out, rows.Err()
}

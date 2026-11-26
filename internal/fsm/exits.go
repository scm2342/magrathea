package fsm

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// Exit modes (plans/10, plans/24).
var exitModes = []string{"off", "optional", "default-on", "required"}

// maxOfferExits is the largest number of exit nodes in one offer.
const maxOfferExits = 16

// putExitNode adds or changes an exit node (plans/24, ADR-0016).
func (c *changeSet) putExitNode(ctx context.Context, o *raftv1.PutExitNode) error {
	if err := c.require(rolesAdmin, "PutExitNode"); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.ExitNode, o.GetId()):
		return reject("exit node ID %q invalid", o.GetId())
	case !validName(o.GetName()):
		return reject("exit node name %q: a DNS label", o.GetName())
	}
	if dup, err := c.exists(ctx, `SELECT 1 FROM exit_nodes WHERE network_id = ? AND name = ? AND id <> ?`, c.net.id,
		o.GetName(), o.GetId()); err != nil {
		return err
	} else if dup {
		return reject("an exit node %q exists", o.GetName())
	}
	var device, node any // exactly one (plan 27)
	switch {
	case (o.GetDeviceId() == "") == (o.GetNodeId() == ""):
		return reject("exit node %s: exactly one of a device and a server node", o.GetName())
	case o.GetNodeId() != "":
		if err := c.nodeRoutingHost(ctx, o.GetNodeId()); err != nil {
			return err
		}
		node = o.GetNodeId()
	default:
		if ok, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`,
			o.GetDeviceId(), c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("exit node %s: no device %s that is not revoked", o.GetName(), o.GetDeviceId())
		}
		device = o.GetDeviceId()
	}
	return c.exec(ctx, `INSERT INTO exit_nodes (id, network_id, name, device_id, node_id, created_ms) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, device_id = excluded.device_id, node_id = excluded.node_id`,
		o.GetId(), c.net.id, o.GetName(), device, node, c.now)
}

// nodeRoutingHost checks a server node as a gateway or an exit node (plan 27, ADR-0038): the gate is on, and the
// node is active.
func (c *changeSet) nodeRoutingHost(ctx context.Context, nodeID string) error {
	// An older node does not know node_id in RouteGateway and PutExitNode: it would see a gateway without a device.
	if lack, err := featureLack(ctx, c.apply, featureOp(37)); err != nil {
		return err
	} else if len(lack) > 0 {
		return reject("a server node as a gateway or an exit node needs a newer Magrathea on the nodes %s",
			strings.Join(lack, ", "))
	}
	var on bool
	if err := c.tx.QueryRowContext(ctx, `SELECT node_routing FROM networks WHERE id = ?`, c.net.id).Scan(&on); err != nil {
		return err
	}
	if !on {
		return reject("gateways and exit nodes on server nodes are off in this network (magrathea admin node routing on)")
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, nodeID,
		c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no active server node %q", nodeID)
	}
	return nil
}

// setNodeRouting turns the gate of the routing on server nodes on or off (plan 27, ADR-0038): critical when on.
func (c *changeSet) setNodeRouting(ctx context.Context, o *raftv1.SetNodeRouting) error {
	if err := c.require(rolesAdmin, "SetNodeRouting"); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE networks SET node_routing = ? WHERE id = ?`, o.GetEnabled(), c.net.id)
}

// deleteExitNode removes an exit node; the offers lose it.
func (c *changeSet) deleteExitNode(ctx context.Context, o *raftv1.DeleteExitNode) error {
	if err := c.require(rolesAdmin, "DeleteExitNode"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM exit_nodes WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no exit node %q", o.GetId())
	}
	if err := c.exec(ctx, `DELETE FROM exit_nodes WHERE id = ?`, o.GetId()); err != nil {
		return err
	}
	// The offers without this exit node (one ID on each line).
	rows, err := c.tx.QueryContext(ctx, `SELECT target_kind, target_id, exit_node_ids FROM exit_offers WHERE network_id = ?`, c.net.id)
	if err != nil {
		return err
	}
	type offer struct{ kind, id, exits string }
	var offers []offer
	for rows.Next() {
		var f offer
		if err := rows.Scan(&f.kind, &f.id, &f.exits); err != nil {
			rows.Close()
			return err
		}
		offers = append(offers, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range offers {
		list := splitLines(f.exits)
		if i := slices.Index(list, o.GetId()); i >= 0 {
			list = slices.Delete(list, i, i+1)
			if err := c.exec(ctx, `UPDATE exit_offers SET exit_node_ids = ? WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
				strings.Join(list, "\n"), c.net.id, f.kind, f.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// setExitOffer sets or clears the exit node offer of a profile or a group (question 104).
func (c *changeSet) setExitOffer(ctx context.Context, o *raftv1.SetExitOffer) error {
	if err := c.require(rolesAdmin, "SetExitOffer"); err != nil {
		return err
	}
	var target string
	switch o.GetTargetKind() {
	case "profile":
		target = `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	case "group":
		target = `SELECT 1 FROM groups WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	default:
		return reject("exit offer target kind %q (profile or group)", o.GetTargetKind())
	}
	if ok, err := c.exists(ctx, target, o.GetTargetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("exit offer: no %s %q", o.GetTargetKind(), o.GetTargetId())
	}
	if o.GetClear() {
		return c.exec(ctx, `DELETE FROM exit_offers WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
			c.net.id, o.GetTargetKind(), o.GetTargetId())
	}
	switch {
	case !slices.Contains(exitModes, o.GetMode()):
		return reject("exit mode %q (%s)", o.GetMode(), strings.Join(exitModes, ", "))
	case o.GetKillSwitch() != "default" && o.GetKillSwitch() != "on" && o.GetKillSwitch() != "off":
		return reject("kill switch %q (default, on or off)", o.GetKillSwitch())
	case len(o.GetExitNodeIds()) > maxOfferExits:
		return reject("%d exit nodes in the offer (at most %d)", len(o.GetExitNodeIds()), maxOfferExits)
	case o.GetMode() != "off" && len(o.GetExitNodeIds()) == 0:
		return reject("exit mode %s without an exit node", o.GetMode())
	}
	exits := slices.Clone(o.GetExitNodeIds())
	slices.Sort(exits)
	if len(slices.Compact(exits)) != len(o.GetExitNodeIds()) {
		return reject("an exit node twice in the offer")
	}
	for _, id := range exits {
		if ok, err := c.exists(ctx, `SELECT 1 FROM exit_nodes WHERE id = ? AND network_id = ?`, id, c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("exit offer: no exit node %q", id)
		}
	}
	// The priority (question 107) needs release 0.8 on all nodes: an older node ignores the field.
	if o.GetPriority() != 0 {
		lack, err := featureLack(ctx, c.apply, featureOp(31))
		if err != nil {
			return err
		}
		if len(lack) > 0 {
			return reject("the priority of an exit offer needs a newer Magrathea on the nodes %s", strings.Join(lack, ", "))
		}
	}
	return c.exec(ctx, `INSERT INTO exit_offers (network_id, target_kind, target_id, mode, exit_node_ids, kill_switch,
			block_local_network, priority) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (network_id, target_kind, target_id) DO UPDATE SET mode = excluded.mode,
			exit_node_ids = excluded.exit_node_ids, kill_switch = excluded.kill_switch,
			block_local_network = excluded.block_local_network, priority = excluded.priority`,
		c.net.id, o.GetTargetKind(), o.GetTargetId(), o.GetMode(), strings.Join(exits, "\n"), o.GetKillSwitch(),
		o.GetBlockLocalNetwork(), o.GetPriority())
}

// exitNodeBefore returns the exit node with the ID as a PutExitNode, or nil (for the undo operations).
func exitNodeBefore(ctx context.Context, q Querier, id string) (*raftv1.PutExitNode, error) {
	e := &raftv1.PutExitNode{Id: id}
	err := q.QueryRowContext(ctx, `SELECT name, coalesce(device_id, ''), coalesce(node_id, '') FROM exit_nodes WHERE id = ?`,
		id).Scan(&e.Name, &e.DeviceId, &e.NodeId)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return e, err
}

// exitOfferBefore returns the offer of the target as a SetExitOffer (clear when there is none).
func exitOfferBefore(ctx context.Context, q Querier, kind, id string) (*raftv1.SetExitOffer, error) {
	o := &raftv1.SetExitOffer{TargetKind: kind, TargetId: id}
	var exits string
	err := q.QueryRowContext(ctx, `SELECT mode, exit_node_ids, kill_switch, block_local_network, priority FROM exit_offers
		WHERE target_kind = ? AND target_id = ?`, kind, id).Scan(&o.Mode, &exits, &o.KillSwitch, &o.BlockLocalNetwork, &o.Priority)
	if errors.Is(err, sql.ErrNoRows) {
		o.Clear = true
		return o, nil
	}
	o.ExitNodeIds = splitLines(exits)
	return o, err
}

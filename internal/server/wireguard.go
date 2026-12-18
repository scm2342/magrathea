package server

// The WireGuard bridge (plan 58 §9, ADR-0090): the host device records the keys of its bridge and gets the certificate
// of the bridge identity.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// RecordWireGuardBridgeKeys submits the keys of a bridge of the calling device. The state machine checks the
// signature with the device key of the host.
func (a *agentService) RecordWireGuardBridgeKeys(ctx context.Context,
	req *connect.Request[apiv1.RecordWireGuardBridgeKeysRequest]) (*connect.Response[apiv1.RecordWireGuardBridgeKeysResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	k := &signv1.WireGuardBridgeKeys{}
	if err := proto.Unmarshal(req.Msg.GetKeys().GetBody(), k); err != nil || k.GetDeviceId() != id {
		return nil, invalid("the keys are not of this device")
	}
	if wait := s.limits.renew.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_RECORD_WIREGUARD_BRIDGE_KEYS,
		&raftv1.RecordWireGuardBridgeKeys{Keys: req.Msg.GetKeys()}); err != nil {
		s.log.Info("WireGuard bridge keys refused", "device", id, "bridge", k.GetBridgeId(), "error", err)
		return nil, err
	}
	s.audit(ctx, id, auditWireGuardBridgeKeys, k.GetBridgeId(), map[string]any{"device": id})
	return connect.NewResponse(&apiv1.RecordWireGuardBridgeKeysResponse{}), nil
}

// RenewWireGuardBridge issues the certificate of the identity of a bridge of the calling device, from the entitlement
// that the voters signed (ADR-0052). The certificate goes into the issue log of the host device: its revocation also
// blocks the certificate of the identity.
func (a *agentService) RenewWireGuardBridge(ctx context.Context,
	req *connect.Request[apiv1.RenewWireGuardBridgeRequest]) (*connect.Response[apiv1.RenewWireGuardBridgeResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	if wait := s.limits.renew.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	bridge := req.Msg.GetBridgeId()
	var host sql.NullString
	err := s.cfg.State.QueryRowContext(ctx, `SELECT device_id FROM wireguard_bridges WHERE id = ? AND deleted_ms IS NULL`,
		bridge).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && host.String != id) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this device is not the host of the bridge"))
	} else if err != nil {
		return nil, err
	}
	if local, err := s.locallyRevoked(ctx); err != nil {
		return nil, err
	} else if local[id] {
		return nil, errLocallyRevoked(id)
	}
	e, err := statemodel.Entitlement(ctx, s.cfg.State, bridge)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the bridge has no keys, or its host is "+
			"not active"))
	}
	var networks, unsafe []netip.Prefix
	for _, l := range []struct {
		in  []string
		out *[]netip.Prefix
	}{{e.GetNetworks(), &networks}, {e.GetUnsafeNetworks(), &unsafe}} {
		for _, p := range l.in {
			pr, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, err
			}
			*l.out = append(*l.out, pr)
		}
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	proof, err := s.proof(ctx, "operational", bridge)
	if err != nil {
		return nil, err
	}
	lifetime := min(time.Duration(e.GetMaxLifetimeMs())*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	c, err := ca.Issue(pki.HostCertRequest{Name: e.GetName(), Networks: networks, Groups: e.GetGroups(),
		UnsafeNetworks: unsafe, PublicKey: e.GetNebulaPubkey(), Lifetime: lifetime, Proof: proof}, now)
	if err != nil {
		s.metrics.certs.WithLabelValues("operational", "error").Inc()
		return nil, fmt.Errorf("issue the certificate of the bridge identity %s: %w", bridge, err)
	}
	s.metrics.certs.WithLabelValues("operational", "ok").Inc()
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, s.cfg.State, id)
	if err != nil {
		return nil, err
	}
	if err := s.recordIssued(ctx, id, d.keyEpoch, "operational", e.GetGroups(), proof.Line, c.Fingerprint,
		c.NotBefore(), c.NotAfter(), now); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RenewWireGuardBridgeResponse{Cert: pem}), nil
}

// ReportWireGuardContacts submits the last handshakes of the peers of a bridge of the calling device (plan 58 §6):
// only the host of the bridge, only peers of the bridge, no time in the future. The node submits a contact only when
// it is newer than the state by presenceFresh (the view of the connected devices on) or by a day (off): the log does
// not grow with each handshake.
func (a *agentService) ReportWireGuardContacts(ctx context.Context,
	req *connect.Request[apiv1.ReportWireGuardContactsRequest]) (*connect.Response[apiv1.ReportWireGuardContactsResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	m := req.Msg
	if n := len(m.GetContacts()); n == 0 || n > 253 {
		return nil, invalid("1 to 253 contacts")
	}
	var host sql.NullString
	err := s.cfg.State.QueryRowContext(ctx, `SELECT device_id FROM wireguard_bridges WHERE id = ? AND deleted_ms IS NULL`,
		m.GetBridgeId()).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) || err == nil && host.String != id {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this device is not the host of the bridge"))
	} else if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	if wait := s.limits.report.Allow(id+"/wireguard", now); wait > 0 {
		s.metrics.limited.WithLabelValues("report").Inc()
		return nil, tooMany(wait)
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	on, err := fsm.PresenceOn(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	const day = int64(24 * time.Hour / time.Millisecond)
	out := &raftv1.ReportPeerContact{BridgeId: m.GetBridgeId()}
	for _, c := range m.GetContacts() {
		ms := c.GetHandshakeMs()
		if ms <= 0 || ms > now.Add(time.Minute).UnixMilli() {
			return nil, invalid("the time of a handshake")
		}
		var stored int64
		err := s.cfg.State.QueryRowContext(ctx, `SELECT seen_ms FROM wireguard_peers WHERE id = ? AND bridge_id = ?`,
			c.GetPeerId(), m.GetBridgeId()).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, invalid("not a peer of the bridge: " + c.GetPeerId())
		} else if err != nil {
			return nil, err
		}
		ms = min(ms, now.UnixMilli())
		if (on && ms-stored >= presenceFresh.Milliseconds()) || (!on && ms/day > stored/day) {
			out.Contacts = append(out.Contacts, &raftv1.PeerContact{PeerId: c.GetPeerId(), SeenMs: ms})
		}
	}
	if len(out.GetContacts()) > 0 {
		if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_PEER_CONTACT, out); err != nil {
			s.log.Info("WireGuard peer contacts refused", "device", id, "bridge", m.GetBridgeId(), "error", err)
			return nil, err
		}
	}
	return connect.NewResponse(&apiv1.ReportWireGuardContactsResponse{}), nil
}

// bridgeConfigs returns the WireGuard bridges of each host (by host ID): the Nebula configuration of the identity and
// the active peers of the model (plan 58 §9).
func (s *Server) bridgeConfigs(ctx context.Context, model *policy.Model, pol *policy.Output, zone *zoneNames,
	nebulaYAML func(policy.Host) ([]byte, error)) (map[string][]*apiv1.WireGuardBridgeConfig, error) {
	out := map[string][]*apiv1.WireGuardBridgeConfig{}
	hosts := map[string]policy.Host{}
	for _, h := range model.Hosts {
		hosts[h.ID] = h
	}
	for _, b := range model.Bridges {
		id := hosts[b.HostID]
		var host, endpoint, pub string
		var device, node sql.NullString
		var nebula []byte
		var forward bool
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT device_id, node_id, endpoint, public_key, nebula_pubkey,
			dns_forward FROM wireguard_bridges WHERE id = ?`, b.HostID).Scan(&device, &node, &endpoint, &pub, &nebula,
			&forward); err != nil {
			return nil, err
		}
		host = device.String + node.String
		if ok, err := hostsBridges(ctx, s.cfg.State, device, node); err != nil {
			return nil, err
		} else if !ok {
			continue // the agent of the host can not run a bridge (plan 58 §3)
		}
		_, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, err
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		yml, err := nebulaYAML(id)
		if err != nil {
			return nil, err
		}
		c := &apiv1.WireGuardBridgeConfig{BridgeId: b.HostID, Name: b.Name, ListenPort: uint32(p), PublicKey: pub,
			NebulaPubkey: nebula, Pools: []string{b.Pool4.String(), b.Pool6.String()}, NebulaConfig: yml,
			DnsForward: forward, Ip4: id.IP4.String(), Ip6: id.IP6.String()}
		for _, peer := range model.Peers {
			if peer.Bridge != b.Name {
				continue
			}
			pc := &apiv1.WireGuardPeerConfig{Id: peer.ID, Name: peer.Name, Ip4: peer.IP4.String(), Ip6: peer.IP6.String()}
			if err := s.cfg.State.QueryRowContext(ctx, `SELECT public_key, end_ms FROM wireguard_peers WHERE id = ?`,
				peer.ID).Scan(&pc.PublicKey, &pc.EndMs); err != nil {
				return nil, err
			}
			// The idle limit (plan 58 §6, ADR-0059): the bridge removes an idle peer itself; a renewal by the owner
			// (the confirmation) or a new contact moves the time.
			if at, err := statemodel.PeerIdleAt(ctx, s.cfg.State, peer.ID); err != nil {
				return nil, err
			} else if at > 0 && at < pc.EndMs {
				pc.EndMs = at
			}
			c.Peers = append(c.Peers, pc)
		}
		bridgeDNS(c, model, pol, zone, id)
		out[host] = append(out[host], c)
	}
	return out, nil
}

// hostsBridges reports whether the host of a bridge reports the capability WireGuardBridge: a device in its posture,
// a server node in its node version.
func hostsBridges(ctx context.Context, q *sql.DB, device, node sql.NullString) (bool, error) {
	var fs sql.NullString
	var err error
	if device.Valid {
		err = q.QueryRowContext(ctx, `SELECT features FROM device_postures WHERE device_id = ?`, device.String).Scan(&fs)
	} else {
		err = q.QueryRowContext(ctx, `SELECT features FROM node_versions WHERE node_id = ?`, node.String).Scan(&fs)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return slices.Contains(strings.Split(fs.String, "\n"), devfeature.WireGuardBridge), nil
}

// bridgeDNS sets the DNS of a bridge (plan 58 §5): one view with the records of all its peers, and the indexes of the
// records of each peer.
func bridgeDNS(c *apiv1.WireGuardBridgeConfig, model *policy.Model, pol *policy.Output, zone *zoneNames,
	identity policy.Host) {
	byPeer := map[string]policy.Peer{}
	for _, p := range model.Peers {
		byPeer[p.ID] = p
	}
	views := make([][]*apiv1.ZoneRecord, len(c.Peers))
	var all []*apiv1.ZoneRecord
	for i, pc := range c.Peers {
		views[i] = zone.peerView(model, pol, identity, byPeer[pc.GetId()])
		all = append(all, views[i]...)
	}
	c.Dns = &apiv1.ZoneView{Zone: zone.zone, Records: sortRecords(all)}
	index := map[[3]string]uint32{}
	for i, r := range c.Dns.Records {
		index[[3]string{r.GetName(), r.GetType(), r.GetValue()}] = uint32(i)
	}
	for i, pc := range c.Peers {
		for _, r := range views[i] {
			pc.DnsRecords = append(pc.DnsRecords, index[[3]string{r.GetName(), r.GetType(), r.GetValue()}])
		}
	}
}

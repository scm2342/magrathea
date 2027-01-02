package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/reports"
	"github.com/scm2342/magrathea/internal/statemodel"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
)

// snapshot is the compiled configuration of all hosts at one applied Raft index.
type snapshot struct {
	index           uint64
	manifestVersion uint64
	bundles         map[string]*apiv1.ConfigBundle // by device or node ID
	// k8sIdentity: the effective identity of the caller of the permitted Kubernetes publications (plan 66 §4), by
	// publication ID.
	k8sIdentity map[string]k8sIdentity
	// serviceIdentity and workloadIdentity are the effective identity of the caller of each service identity (by its
	// ID) and of each workload class with the option identity (by the class ID; plan 74 step f).
	serviceIdentity, workloadIdentity map[string]identityState
	// related reports whether the policy gives the hosts with the IDs a and b a tunnel (S-519; policy.Output.Related).
	related func(a, b string) bool
}

// nebulaConfig is the Nebula configuration that the server makes for a host (the agent reads it with an allowlist
// of the keys, ADR-0043).
type nebulaConfig = nebulacfg.Config

type nodeInfo struct {
	id, ip4   string
	endpoints []string
	relay     bool // a Nebula relay (ADR-0051)
}

// config returns the snapshot at the current applied index. It compiles only when the index changed.
func (s *Server) config(ctx context.Context) (*snapshot, error) {
	// With queued enrollments (question 100): the configurations of the overlay, also for the queued devices.
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	if view != s.cfg.State {
		return s.overlayConfig(ctx, view)
	}
	var index uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT applied_index FROM fsm_state`).Scan(&index); err != nil {
		return nil, err
	}
	// The local revocations change the blocklist without a new index (plans/07).
	var local string
	if err := s.cfg.Local.QueryRowContext(ctx, `SELECT count(*) || '/' || coalesce(max(created_ms), 0) FROM local_revocations`).
		Scan(&local); err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cache != nil && s.cache.index == index && s.cacheLocal == local {
		return s.cache, nil
	}
	s.cacheLocal = local
	snap, err := s.build(ctx, s.cfg.State, index)
	if err != nil {
		return nil, err
	}
	// The staged rollout (plans/08 G7): the configurations from before it, for its held hosts.
	if err := s.updateHeld(ctx, s.cache); err != nil {
		return nil, err
	}
	// A host keeps its version while its configuration does not change (the version is the index of the change).
	if s.cache != nil {
		for id, b := range snap.bundles {
			if old := s.cache.bundles[id]; old != nil && bytes.Equal(old.GetConfigHash(), b.GetConfigHash()) {
				b.ConfigVersion = old.GetConfigVersion()
			}
		}
	}
	s.cache = snap
	return snap, nil
}

// build compiles the configurations of all hosts from the state.
func (s *Server) build(ctx context.Context, q querier, index uint64) (*snapshot, error) {
	ctx, span := s.tracerOf().Start(ctx, "config.compile")
	defer span.End()
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	snap := &snapshot{index: index, bundles: map[string]*apiv1.ConfigBundle{}}

	// Manifest: the CA bundle (plans/16).
	var signedRaw []byte
	if err := q.QueryRowContext(ctx, `SELECT version, signed FROM manifests ORDER BY version DESC LIMIT 1`).
		Scan(&snap.manifestVersion, &signedRaw); err != nil {
		return nil, err
	}
	signed, m := &signv1.Signed{}, &signv1.Manifest{}
	if err := proto.Unmarshal(signedRaw, signed); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(signed.GetBody(), m); err != nil {
		return nil, err
	}
	caBundle := manifest.BundlePEM(m)

	// Nodes: the lighthouses of Phase 1.
	var nodes []nodeInfo
	rows, err := q.QueryContext(ctx, `SELECT id, ip4, relay FROM nodes WHERE state = 'active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ni nodeInfo
		if err := rows.Scan(&ni.id, &ni.ip4, &ni.relay); err != nil {
			rows.Close()
			return nil, err
		}
		nodes = append(nodes, ni)
	}
	rows.Close()
	// The relays (ADR-0051): the overlay addresses of the nodes that the admin selected.
	var relays []string
	for _, n := range nodes {
		if n.relay {
			relays = append(relays, n.ip4)
		}
	}
	// The time of the state: the old endpoints of a node stay until the end of their overlap (plan 31, question 172).
	// The same on each node at the same index; one node with a seal time ahead does not end them (S-177).
	stateMs, err := fsm.StateTime(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := range nodes {
		eps, err := column(ctx, q, `SELECT endpoint FROM node_endpoints WHERE node_id = ?
			AND (retired_until_ms IS NULL OR retired_until_ms > ?) ORDER BY endpoint`, nodes[i].id, stateMs)
		if err != nil {
			return nil, err
		}
		nodes[i].endpoints = eps
	}

	// The compiler model (internal/statemodel: the same model as the effects of the FSM, plans/19).
	model, err := statemodel.Model(ctx, q, n.id, n.zone, s.cfg.APIPort)
	if err != nil {
		return nil, err
	}
	ids, err := column(ctx, q, `SELECT id FROM devices WHERE network_id = ? AND state <> 'revoked' ORDER BY id`, n.id)
	if err != nil {
		return nil, err
	}
	rotation := map[string]time.Duration{}
	for _, id := range ids {
		d, err := loadDevice(ctx, q, id)
		if err != nil {
			return nil, err
		}
		rotation[d.id] = d.keyRotation
	}
	text, err := statemodel.Policy(ctx, q, n.id)
	if err != nil {
		return nil, err
	}
	pol, err := policy.Parse(text)
	if err != nil {
		// The FSM checks each new policy; this can only be a policy of an older compiler. Deny is the safe default.
		s.log.Error("policy does not parse; compiling an empty policy", "error", err)
		pol = &policy.Policy{}
	}
	out, err := policy.Compile(pol, model)
	if err != nil {
		return nil, err
	}
	blocklist, err := s.blocklist(ctx)
	if err != nil {
		return nil, err
	}
	zone, err := s.loadZoneNames(ctx, n, model)
	if err != nil {
		return nil, err
	}
	gateways, err := gatewayRoutes(ctx, q, n.id)
	if err != nil {
		return nil, err
	}
	epochs, err := statemodel.IdentityEpochs(ctx, q) // plan 77 §4.4: the epoch group of cert_groups
	if err != nil {
		return nil, err
	}
	grants, err := statemodel.LoadGrants(ctx, q, n.id)
	if err != nil {
		return nil, err
	}
	devSettings, offers, exitHosts, err := deviceSettings(ctx, q, n.id, model, out)
	if err != nil {
		return nil, err
	}
	devFeatures, err := fsm.ActiveDeviceFeatures(ctx, q)
	if err != nil {
		return nil, err
	}
	// Release 0.25.1: the reports of the devices in the bundle (the agreement covers it); only after the gate, so that
	// the nodes of 0.25.0 and 0.25.1 have the same bundles.
	pathReports, _, err := fsm.PathSettings(ctx, q, n.id)
	if err != nil {
		return nil, err
	}
	var gated int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, fsm.FeatureFixes0251).
		Scan(&gated); err != nil {
		return nil, err
	}
	pathReports = pathReports && gated > 0
	// Release 0.35 (plan 47 §4.3): the documents that wait, only when the network has a document (PutDocument needs
	// the gate op/78: all nodes have release 0.35; before it, the same bundles on 0.34 and 0.35).
	var documents bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM documents`).Scan(&documents); err != nil {
		return nil, err
	}
	// Plan 79 §4.10: the causes of the restrictions and the notices of the mode required (nil before the gate
	// gatekeeper/verdicts: the same bundles as 0.59).
	restrictions, err := statemodel.Restrictions(ctx, q, n.id)
	if err != nil {
		return nil, err
	}

	wg4, wg6, err := statemodel.WireGuardRanges(ctx, q, n.id)
	if err != nil {
		return nil, err
	}
	nebulaYAML := func(h policy.Host) ([]byte, error) {
		c := &nebulaConfig{StaticHostMap: map[string][]string{}}
		c.PKI.DisconnectInvalid = out.Hosts[h.ID].PKI.DisconnectInvalid
		c.Firewall = out.Hosts[h.ID].Firewall
		c.Tun = out.Hosts[h.ID].Tun
		c.Punchy.Punch, c.Punchy.Respond = true, true
		c.Lighthouse.Interval = lighthouseInterval
		for _, fp := range blocklist {
			c.PKI.Blocklist = append(c.PKI.Blocklist, hex.EncodeToString(fp))
		}
		if h.Server {
			c.Lighthouse.AmLighthouse = true
			c.Listen.Host, c.Listen.Port = "[::]", nodePort(nodes, h.ID)
			for _, node := range nodes {
				if node.id == h.ID && node.relay {
					c.Relay = &nebulacfg.Relay{AmRelay: true, UseRelays: true}
				}
			}
			// The other nodes (plans/23): the nodes reach each other through Nebula (Raft, forwarding).
			for _, node := range nodes {
				if node.id != h.ID {
					c.StaticHostMap[node.ip4] = node.endpoints
				}
			}
		} else {
			c.Listen.Host = "[::]"
			for _, node := range nodes {
				c.StaticHostMap[node.ip4] = node.endpoints
				c.Lighthouse.Hosts = append(c.Lighthouse.Hosts, node.ip4)
			}
			// The device uses the relays, and others reach it through them (Nebula: the relays of the target).
			if len(relays) > 0 {
				c.Relay = &nebulacfg.Relay{Relays: relays, UseRelays: true}
			}
		}
		return yaml.Marshal(c)
	}
	reportHosts, err := s.reportHosts(ctx, q, n.id, model, gateways, exitHosts)
	if err != nil {
		return nil, err
	}
	var related bool // S-516: before the gate, the same bundles on 0.57 and 0.58
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, fsm.FeatureFixes058).
		Scan(&related); err != nil {
		return nil, err
	}
	hostsByID := map[string]policy.Host{}
	for _, h := range model.Hosts {
		hostsByID[h.ID] = h
	}
	snap.related = func(a, b string) bool {
		ha, oka := hostsByID[a]
		hb, okb := hostsByID[b]
		return oka && okb && out.Related(ha, hb)
	}
	bridges, err := s.bridgeConfigs(ctx, model, out, zone, nebulaYAML)
	if err != nil {
		return nil, err
	}
	services, serviceStates, err := s.serviceConfigs(ctx, q, n.id, n.zone, stateMs, model, out, nebulaYAML)
	if err != nil {
		return nil, err
	}
	if snap.k8sIdentity, err = k8sIdentities(ctx, q, n.id, n.zone, stateMs, model, out); err != nil {
		return nil, err
	}
	k8sTables := map[string]*apiv1.K8SIdentityConfig{} // by the device of the proxy
	for _, st := range snap.k8sIdentity {
		if st.config != nil {
			k8sTables[st.device] = st.config
		}
	}
	workloadTables, workloadStates, err := workloadIdentities(ctx, q, n.id, n.zone, stateMs, model, out)
	if err != nil {
		return nil, err
	}
	snap.serviceIdentity, snap.workloadIdentity = serviceStates, workloadStates
	for _, h := range model.Hosts {
		if h.Bridge != "" || h.Service != "" {
			continue // the identity of a bridge or of a service: in the bundle of its host
		}
		yml, err := nebulaYAML(h)
		if err != nil {
			return nil, err
		}
		// The hash covers the content, not the version.
		b := &apiv1.ConfigBundle{NebulaConfig: yml, CaBundle: caBundle, Blocklist: blocklist,
			KeyRotationMs: rotation[h.ID].Milliseconds(), Dns: zone.view(model, out, h)}
		if h.Device != "" {
			b.DeviceFeatures = devFeatures // question 174: the notice and the enabled features for each agent
			b.PathReports = pathReports
			// Plan 47 §6.2, §6.3: only a managed device of a user (a service device has no acceptance: its agent would
			// stop all its roles; the VM test gateway-exit found it).
			b.CarrierRequired, b.LockedRequired = grants.Applies(h.ID)
			if documents {
				if b.Documents, err = fsm.WaitingDocuments(ctx, q, h.ID); err != nil {
					return nil, err
				}
			}
			b.Restrictions = restrictions[h.ID]
		}
		if h.Operational {
			b.GatewayRoutes = gateways[h.ID]
			if len(b.GatewayRoutes) > 0 && wg4.IsValid() { // plan 58 §3: the NAT of the routes for the peers
				b.WireguardRanges = []string{wg4.String(), wg6.String()}
			}
			b.ExitNode = exitHosts[h.ID]
			b.ExitOffer = offers[h.ID]
			b.Settings = devSettings[h.ID]
			for _, name := range out.RouteUses[h.ID] {
				for _, rt := range model.Routes {
					if rt.Name == name {
						r := &apiv1.GatewayRoute{Name: name}
						for _, p := range rt.CIDRs {
							r.Cidrs = append(r.Cidrs, p.String())
						}
						b.Routes = append(b.Routes, r)
					}
				}
			}
			if h.Device != "" {
				// The groups of the model have no epoch group (it is not a group of the policy); the certificate has
				// it (statemodel.Groups), so the agent renews after the start of an epoch.
				b.CertGroups = slices.Sorted(slices.Values(statemodel.WithEpochGroup(h.Groups, epochs[h.ID])))
			}
		}
		for _, node := range nodes {
			b.ServerNodes = append(b.ServerNodes, &apiv1.ServerNodeAddress{NodeId: node.id, Ip4: node.ip4})
		}
		if h.Device != "" {
			// Plan 65 §3.1: only while the network has a reporting grant, and only the hosts that the policy gives (S-516).
			for _, r := range reportHosts {
				if !related || out.Related(h, r.host) {
					b.ReportHosts = append(b.ReportHosts, r.ReportHost)
				}
			}
		}
		b.WireguardBridges = bridges[h.ID]
		b.Services = services[h.ID]
		b.K8SIdentity = k8sTables[h.ID]           // plan 66 §4: only the proxy of the publication
		b.WorkloadIdentity = workloadTables[h.ID] // plan 73 §6: only an instance of a class with the option identity
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(b)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		b.ConfigHash, b.ConfigVersion = sum[:], index
		snap.bundles[h.ID] = b
	}
	return snap, nil
}

// gatewayRoutes returns the routes of each gateway (plans/24), by host ID (a device, or a server node when the gate
// of plan 27 is on), sorted by name.
func gatewayRoutes(ctx context.Context, q querier, networkID string) (map[string][]*apiv1.GatewayRoute, error) {
	nodes, err := statemodel.NodeRouting(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	grants, err := statemodel.LoadGrants(ctx, q, networkID) // plan 47 §6.2: only the accepted roles
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT g.host, r.name, r.cidrs, r.routed, r.site_connections
		FROM (SELECT route_id, device_id AS host FROM route_gateways
			UNION ALL SELECT route_id, node_id FROM route_node_gateways WHERE ?) g
		JOIN routes r ON r.id = g.route_id WHERE r.network_id = ? ORDER BY g.host, r.name`, nodes, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]*apiv1.GatewayRoute{}
	for rows.Next() {
		var device, cidrs string
		r := &apiv1.GatewayRoute{}
		if err := rows.Scan(&device, &r.Name, &cidrs, &r.Routed, &r.SiteConnections); err != nil {
			return nil, err
		}
		r.Cidrs = strings.Split(cidrs, "\n")
		if !grants.CarrierAllowsRoute(device, r.GetName(), r.GetCidrs()) {
			continue
		}
		out[device] = append(out[device], r)
	}
	return out, rows.Err()
}

// nodePort is the UDP port of the first endpoint of the node (default 4242, the Nebula default).
func nodePort(nodes []nodeInfo, id string) int {
	for _, n := range nodes {
		if n.id == id && len(n.endpoints) > 0 {
			if _, p, err := net.SplitHostPort(n.endpoints[0]); err == nil {
				if port, err := strconv.Atoi(p); err == nil {
					return port
				}
			}
		}
	}
	return 4242
}

// blocklist returns the fingerprints of the certificates that are not expired (plans/02) of revoked devices, the
// operational certificates of suspended devices (F34), and
// of older key epochs of a device (key rotation, plans/16): from the replicated issue log and from the local issue
// log of this node.
func (s *Server) blocklist(ctx context.Context) ([][]byte, error) {
	now := s.cfg.Now().UnixMilli()
	type devKey struct {
		revoked   bool
		suspended bool // F34: the operational certificates of a suspended device are blocked (not the bootstrap one)
		epoch     uint64
	}
	devices := map[string]devKey{}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, state, key_epoch FROM devices
		WHERE state IN ('revoked', 'suspended', 'lapsed') OR key_epoch > 0`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, state string
		var epoch uint64
		if err := rows.Scan(&id, &state, &epoch); err != nil {
			rows.Close()
			return nil, err
		}
		// A lapsed device (plan 32 §2.4) as a suspended one: its operational certificates are blocked.
		devices[id] = devKey{revoked: state == "revoked", suspended: state == "suspended" || state == "lapsed", epoch: epoch}
	}
	rows.Close()
	// The local revocations of this node (plans/07): blocked here before the cluster has them.
	local, err := s.locallyRevoked(ctx)
	if err != nil {
		return nil, err
	}
	for id := range local {
		devices[id] = devKey{revoked: true}
	}
	set := map[string][]byte{}
	for id := range local {
		fps, err := column(ctx, s.cfg.State, `SELECT hex(fingerprint) FROM issued_certs WHERE device_id = ? AND not_after_ms > ?`, id, now)
		if err != nil {
			return nil, err
		}
		for _, h := range fps {
			if fp, err := hex.DecodeString(h); err == nil {
				set[string(fp)] = fp
			}
		}
	}
	// A device that the gate of the documents or a gatekeeper restricted (release 0.35, plan 47 §4.4; plan 79 §4.4, the
	// view restricted_devices): each operational certificate
	// that has another group than mg:restricted is blocked (S-111: by the groups, not by the time: the step has the
	// time of the hour of the freshness statement, and a renewal before its apply has all groups).
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT c.fingerprint FROM issued_certs c JOIN devices d ON d.id = c.device_id
		WHERE (d.state = 'revoked' OR c.key_epoch < d.key_epoch OR (d.state IN ('suspended', 'lapsed') AND c.kind = 'operational')
			OR (d.id IN (SELECT device_id FROM restricted_devices) AND c.kind = 'operational' AND NOT (
				EXISTS (SELECT 1 FROM issued_cert_groups g WHERE g.fingerprint = c.fingerprint AND g.group_name = ?)
				AND NOT EXISTS (SELECT 1 FROM issued_cert_groups g WHERE g.fingerprint = c.fingerprint AND g.group_name <> ?))))
		AND c.not_after_ms > ?`, policy.GroupRestricted, policy.GroupRestricted, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fp []byte
		if err := rows.Scan(&fp); err != nil {
			rows.Close()
			return nil, err
		}
		set[string(fp)] = fp
	}
	rows.Close()
	// The certificates of this node that are not replicated yet (S-111): the same rule for a restricted device.
	restricted, err := column(ctx, s.cfg.State, `SELECT device_id FROM restricted_devices`) // plan 79 §4.4: each cause
	if err != nil {
		return nil, err
	}
	if len(devices) > 0 || len(restricted) > 0 {
		rows, err = s.cfg.Local.QueryContext(ctx, `SELECT payload FROM local_issued_certs`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var payload []byte
			if err := rows.Scan(&payload); err != nil {
				rows.Close()
				return nil, err
			}
			c := &raftv1.IssuedCert{}
			if proto.Unmarshal(payload, c) != nil || c.GetNotAfterMs() <= now {
				continue
			}
			if d, ok := devices[c.GetDeviceId()]; ok && (d.revoked || c.GetKeyEpoch() < d.epoch ||
				(d.suspended && c.GetKind() == "operational")) {
				set[string(c.GetFingerprint())] = c.GetFingerprint()
			}
			if c.GetKind() == "operational" && slices.Contains(restricted, c.GetDeviceId()) &&
				!slices.Equal(c.GetGroups(), []string{policy.GroupRestricted}) {
				set[string(c.GetFingerprint())] = c.GetFingerprint()
			}
		}
		rows.Close()
	}
	old, err := s.oldBridgeCerts(ctx, now)
	if err != nil {
		return nil, err
	}
	services, err := s.oldServiceCerts(ctx, now)
	if err != nil {
		return nil, err
	}
	for _, fp := range slices.Concat(old, services) {
		set[string(fp)] = fp
	}
	um, err := s.unmanagedBlocked(ctx, now)
	if err != nil {
		return nil, err
	}
	for _, fp := range um {
		set[string(fp)] = fp
	}
	out := make([][]byte, 0, len(set))
	for _, fp := range set {
		out = append(out, fp)
	}
	slices.SortFunc(out, bytes.Compare)
	return out, nil
}

// oldServiceCerts returns the certificates of the service identities that end (plan 61 §5): of an identity that is
// removed, and of an identity from before the record of its current key (the issue time, NotBefore plus
// ClockTolerance, before the record; as S-415). The issue log has the identity as the subject of the certificate.
// The certificates of a host that is revoked, suspended or restricted are blocked with the host.
func (s *Server) oldServiceCerts(ctx context.Context, now int64) ([][]byte, error) {
	tol := pki.ClockTolerance.Milliseconds()
	since := map[string]int64{} // identity -> the record of its key; -1: removed
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, CASE WHEN removed_ms IS NULL THEN nebula_key_ms ELSE -1 END
		FROM service_identities WHERE removed_ms IS NOT NULL OR nebula_key_ms > 0`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			rows.Close()
			return nil, err
		}
		since[id] = at
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(since) == 0 {
		return nil, err
	}
	old := func(subject string, notBefore int64) bool {
		at, ok := since[subject]
		return ok && (at < 0 || notBefore+tol < at)
	}
	var out [][]byte
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT fingerprint, subject_id, not_before_ms FROM issued_certs
		WHERE subject_id IS NOT NULL AND kind = 'operational' AND not_after_ms > ?`, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fp []byte
		var subject string
		var nb int64
		if err := rows.Scan(&fp, &subject, &nb); err != nil {
			rows.Close()
			return nil, err
		}
		if old(subject, nb) {
			out = append(out, fp)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	local, err := s.cfg.Local.QueryContext(ctx, `SELECT payload FROM local_issued_certs`)
	if err != nil {
		return nil, err
	}
	defer local.Close()
	for local.Next() {
		var payload []byte
		if err := local.Scan(&payload); err != nil {
			return nil, err
		}
		c := &raftv1.IssuedCert{}
		if proto.Unmarshal(payload, c) == nil && c.GetSubjectId() != "" && c.GetNotAfterMs() > now &&
			old(c.GetSubjectId(), c.GetNotBeforeMs()) {
			out = append(out, c.GetFingerprint())
		}
	}
	return out, local.Err()
}

// oldBridgeCerts returns the certificates of the identity of a bridge from before the record of its current Nebula
// key (S-415: a rekey blocks the old certificate). The issue log has no key: the issue time (NotBefore plus
// ClockTolerance) before the record decides; bridgeCert issues no certificate with an earlier issue time. A host has
// at most one bridge; a bridge on a server node has the certificates that the node issued without a device.
func (s *Server) oldBridgeCerts(ctx context.Context, now int64) ([][]byte, error) {
	type host struct{ device, node string }
	since := map[host]int64{}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT coalesce(device_id, ''), coalesce(node_id, ''), nebula_key_ms
		FROM wireguard_bridges WHERE deleted_ms IS NULL AND nebula_key_ms > 0`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h host
		var at int64
		if err := rows.Scan(&h.device, &h.node, &at); err != nil {
			rows.Close()
			return nil, err
		}
		since[h] = at
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(since) == 0 {
		return nil, err
	}
	tol := pki.ClockTolerance.Milliseconds()
	old := func(device, node string, notBefore int64) bool {
		h := host{device: device}
		if device == "" {
			h.node = node
		}
		at, ok := since[h]
		return ok && notBefore+tol < at
	}
	var out [][]byte
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT c.fingerprint, coalesce(c.device_id, ''), c.node_id, c.not_before_ms
		FROM issued_certs c JOIN issued_cert_groups g ON g.fingerprint = c.fingerprint AND g.group_name = ?
		WHERE c.kind = 'operational' AND c.not_after_ms > ?`, policy.GroupWireGuardBridge, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fp []byte
		var device, node string
		var nb int64
		if err := rows.Scan(&fp, &device, &node, &nb); err != nil {
			rows.Close()
			return nil, err
		}
		if old(device, node, nb) {
			out = append(out, fp)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	local, err := s.cfg.Local.QueryContext(ctx, `SELECT payload FROM local_issued_certs`)
	if err != nil {
		return nil, err
	}
	defer local.Close()
	for local.Next() {
		var payload []byte
		if err := local.Scan(&payload); err != nil {
			return nil, err
		}
		c := &raftv1.IssuedCert{}
		if proto.Unmarshal(payload, c) != nil || c.GetNotAfterMs() <= now ||
			!slices.Contains(c.GetGroups(), policy.GroupWireGuardBridge) {
			continue
		}
		if old(c.GetDeviceId(), c.GetNodeId(), c.GetNotBeforeMs()) {
			out = append(out, c.GetFingerprint())
		}
	}
	return out, local.Err()
}

// unmanagedBlocked returns the certificates of unmanaged devices that the device must not use any more (F42 of the
// security review): each older certificate after a newer one, and each certificate with a group that the device no
// longer has (they live up to 90 days). The groups come from the replicated issue log and the local one of this node.
func (s *Server) unmanagedBlocked(ctx context.Context, now int64) ([][]byte, error) {
	type cert struct {
		fp        []byte
		notBefore int64
		groups    map[string]bool
	}
	certs := map[string]map[string]*cert{} // device → fingerprint → certificate
	add := func(device string, fp []byte, notBefore int64, group string) {
		if certs[device] == nil {
			certs[device] = map[string]*cert{}
		}
		c := certs[device][string(fp)]
		if c == nil {
			c = &cert{fp: fp, notBefore: notBefore, groups: map[string]bool{}}
			certs[device][string(fp)] = c
		}
		if group != "" {
			c.groups[group] = true
		}
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT c.device_id, c.fingerprint, c.not_before_ms, coalesce(g.group_name, '')
		FROM issued_certs c JOIN unmanaged_devices u ON u.device_id = c.device_id
		LEFT JOIN issued_cert_groups g ON g.fingerprint = c.fingerprint
		WHERE c.kind = 'operational' AND c.not_after_ms > ?`, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var device, group string
		var fp []byte
		var nb int64
		if err := rows.Scan(&device, &fp, &nb, &group); err != nil {
			rows.Close()
			return nil, err
		}
		add(device, fp, nb, group)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	unmanaged, err := column(ctx, s.cfg.State, `SELECT device_id FROM unmanaged_devices`)
	if err != nil {
		return nil, err
	}
	isUnmanaged := map[string]bool{}
	for _, d := range unmanaged {
		isUnmanaged[d] = true
	}
	payloads, err := s.cfg.Local.QueryContext(ctx, `SELECT payload FROM local_issued_certs`)
	if err != nil {
		return nil, err
	}
	for payloads.Next() {
		var payload []byte
		if err := payloads.Scan(&payload); err != nil {
			payloads.Close()
			return nil, err
		}
		c := &raftv1.IssuedCert{}
		if proto.Unmarshal(payload, c) != nil || c.GetNotAfterMs() <= now || c.GetKind() != "operational" ||
			!isUnmanaged[c.GetDeviceId()] {
			continue
		}
		add(c.GetDeviceId(), c.GetFingerprint(), c.GetNotBeforeMs(), "")
		for _, g := range c.GetGroups() {
			add(c.GetDeviceId(), c.GetFingerprint(), c.GetNotBeforeMs(), g)
		}
	}
	payloads.Close()
	if err := payloads.Err(); err != nil {
		return nil, err
	}
	var out [][]byte
	for device, cs := range certs {
		var user, profile, login sql.NullString
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT d.owner_user_id, d.owner_profile_id, u.login FROM devices d
			LEFT JOIN users u ON u.id = d.owner_user_id WHERE d.id = ?`, device).Scan(&user, &profile, &login); err != nil {
			return nil, err
		}
		want, err := statemodel.Groups(ctx, s.cfg.State, device, profile.String, user.String, login.String, true)
		if err != nil {
			return nil, err
		}
		allowed := map[string]bool{}
		for _, g := range want {
			allowed[g] = true
		}
		var newest *cert
		for _, c := range cs {
			if newest == nil || c.notBefore > newest.notBefore ||
				(c.notBefore == newest.notBefore && bytes.Compare(c.fp, newest.fp) > 0) {
				newest = c
			}
		}
		for _, c := range cs {
			extra := false
			for g := range c.groups {
				if !allowed[g] {
					extra = true
				}
			}
			if c != newest || extra {
				out = append(out, c.fp)
			}
		}
	}
	return out, nil
}

// column returns the first column of a query.
func column(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// NodeConfig returns the configuration bundle of this node (its own Nebula: lighthouse; plans/18).
func (s *Server) NodeConfig(ctx context.Context) (*apiv1.ConfigBundle, error) {
	snap, err := s.config(ctx)
	if err != nil {
		return nil, err
	}
	b := s.bundleFor(snap, s.cfg.NodeID)
	if b == nil {
		return nil, errors.New("server: this node is not an active node of the network")
	}
	return b, nil
}

// lighthouseInterval is the time in seconds between the reports of a device to the lighthouses (Nebula
// lighthouse.interval; default 60). A lighthouse forgets a host when it closes the tunnel to it (a certificate on
// the blocklist after a key rotation, a restart of the lighthouse); new tunnels to that host then fail until its
// next report (plans/18).
const lighthouseInterval = 10

// overlayConfig compiles the configurations from the overlay (question 100), once for each overlay.
func (s *Server) overlayConfig(ctx context.Context, view *sql.DB) (*snapshot, error) {
	var index uint64
	if err := view.QueryRowContext(ctx, `SELECT applied_index FROM fsm_state`).Scan(&index); err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.overCache != nil && s.overCache.index == index {
		return s.overCache, nil
	}
	snap, err := s.build(ctx, view, index)
	if err != nil {
		return nil, err
	}
	s.overCache = snap
	return snap, nil
}

// reportHost is a host that is not a device of a user.
type reportHost struct {
	*apiv1.ReportHost
	host policy.Host
}

// reportHosts returns the hosts that are not devices of users, while the network has a reporting grant (plan 65 §3.1,
// S2-09): the agent reports a tunnel to one of them in the class services, and a tunnel to another host in
// peer-kinds. Sorted by the address.
func (s *Server) reportHosts(ctx context.Context, q querier, networkID string, model *policy.Model,
	gateways map[string][]*apiv1.GatewayRoute, exitHosts map[string]bool) ([]reportHost, error) {
	if on, err := fsm.HasReportingGrant(ctx, q, networkID); err != nil || !on {
		return nil, err
	}
	service, err := column(ctx, q, `SELECT id FROM devices WHERE network_id = ? AND owner_profile_id IS NOT NULL
		AND state <> 'revoked'`, networkID)
	if err != nil {
		return nil, err
	}
	var out []reportHost
	for _, h := range model.Hosts {
		if !h.Operational || !h.IP4.IsValid() {
			continue
		}
		r := &apiv1.ReportHost{Ip4: h.IP4.String(), Id: h.ID}
		switch {
		case h.Server:
			r.Kind = reports.KindServerNode
		case h.Service != "":
			r.Kind, r.Id = reports.KindService, h.Service
		case h.Bridge != "":
			r.Kind = reports.KindWireGuardBridge
		case !slices.Contains(service, h.ID):
			continue // a device of a user: peer-kinds
		case len(gateways[h.ID]) > 0:
			r.Kind = reports.KindGateway
		case exitHosts[h.ID]:
			r.Kind = reports.KindExitNode
		default:
			r.Kind = reports.KindServiceDevice
		}
		out = append(out, reportHost{ReportHost: r, host: h})
	}
	slices.SortFunc(out, func(a, b reportHost) int { return strings.Compare(a.GetIp4(), b.GetIp4()) })
	return out, nil
}

package server

// The services of a device (plan 61 §5, ADR-0093): the host device records the Nebula key of a service identity and
// gets the certificate of the identity.

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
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

// RecordServiceKeys submits the Nebula key of a service identity of the calling device. The state machine checks the
// signature with the device key of the host.
func (a *agentService) RecordServiceKeys(ctx context.Context,
	req *connect.Request[apiv1.RecordServiceKeysRequest]) (*connect.Response[apiv1.RecordServiceKeysResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	k := &signv1.ServiceKeys{}
	if err := proto.Unmarshal(req.Msg.GetKeys().GetBody(), k); err != nil || k.GetDeviceId() != id {
		return nil, invalid("the keys are not of this device")
	}
	if wait := s.limits.renew.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_RECORD_SERVICE_KEYS,
		&raftv1.RecordServiceKeys{Keys: req.Msg.GetKeys()}); err != nil {
		s.log.Info("service keys refused", "device", id, "identity", k.GetIdentityId(), "error", err)
		return nil, err
	}
	s.audit(ctx, id, auditServiceKeys, k.GetIdentityId(), map[string]any{"device": id})
	return connect.NewResponse(&apiv1.RecordServiceKeysResponse{}), nil
}

// RequestService submits the request of the calling device to publish, change or remove a service of its own (plan 61
// §4.3). The state machine checks the signature of its device key, the time, the rate and the offer.
func (a *agentService) RequestService(ctx context.Context,
	req *connect.Request[apiv1.RequestServiceRequest]) (*connect.Response[apiv1.RequestServiceResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	r := &signv1.DeviceServiceRequest{}
	if err := proto.Unmarshal(req.Msg.GetRequest().GetBody(), r); err != nil || r.GetDeviceId() != id {
		return nil, invalid("the request is not of this device")
	}
	bucket, label := s.limits.requests, "request"
	if r.GetStop() || r.GetRemove() { // S-475: the safe direction has its own budget
		bucket, label = s.limits.requestsSafe, "request_stop"
	}
	if wait := bucket.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues(label).Inc()
		return nil, tooMany(wait)
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_SERVICE_REQUEST,
		&raftv1.ServiceRequest{Request: req.Msg.GetRequest()}); err != nil {
		s.log.Info("service request refused", "device", id, "service", r.GetName(), "error", err)
		return nil, err
	}
	resp := &apiv1.RequestServiceResponse{State: "removed"}
	if !r.GetRemove() {
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT s.id, s.state, CASE s.state WHEN 'active' THEN s.end_ms
			ELSE 0 END FROM services s JOIN service_identities i ON i.service_id = s.id WHERE s.source = 'device'
				AND s.name = ? AND s.state <> 'removed' AND i.device_id = ? AND i.removed_ms IS NULL`, r.GetName(),
			id).Scan(&resp.ServiceId, &resp.State, &resp.EndMs); err != nil {
			return nil, fmt.Errorf("the service after the request: %w", err)
		}
	}
	var owner sql.NullString
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(owner_user_id, owner_profile_id) FROM devices WHERE id = ?`,
		id).Scan(&owner)
	s.audit(ctx, id, auditServiceRequest, cmp.Or(resp.GetServiceId(), r.GetName()), map[string]any{"device": id,
		"owner": owner.String, "name": r.GetName(), "remove": r.GetRemove(), "stop": r.GetStop(), "ports": r.GetPorts(),
		"groups": r.GetGroups(), "zone_names": r.GetZoneNames(), "own": r.GetOwn(), "lifetime_ms": r.GetLifetimeMs(),
		"state": resp.GetState()})
	return connect.NewResponse(resp), nil
}

// RenewService issues the certificate of a service identity of the calling device, from the entitlement that the
// voters signed (ADR-0052), with the checks of Renew. The certificate goes into the issue log of the host device with
// the identity as its subject: the revocation of the host also blocks it.
func (a *agentService) RenewService(ctx context.Context,
	req *connect.Request[apiv1.RenewServiceRequest]) (*connect.Response[apiv1.RenewServiceResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	if wait := s.limits.renew.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	if local, err := s.locallyRevoked(ctx); err != nil {
		return nil, err
	} else if local[id] {
		return nil, errLocallyRevoked(id)
	}
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, view, id)
	if err != nil {
		return nil, err
	}
	if d.state != "active" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the device is "+d.state+", not active"))
	}
	if err := s.checkStaleness(ctx, d.outageBudget); err != nil {
		return nil, err
	}
	if _, err := s.checkIdle(ctx, view, d); err != nil {
		return nil, err
	}
	pem, err := s.serviceCert(ctx, id, d.keyEpoch, req.Msg.GetIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RenewServiceResponse{Cert: pem}), nil
}

// keyRecord returns the time of the record of the Nebula key pub of a service identity or a bridge identity (query:
// the time and the key, in one statement). The entitlement and this read are two reads of the state: when the Raft
// log applied a new key between them, the key is not pub, and the agent asks again (the check of 2026-12-19). Without
// this, the time of the old record with the new key gives a certificate that oldServiceCerts blocks, and the time of
// the new record with the old key gives a certificate of the old key that it does not block.
func keyRecord(ctx context.Context, q *sql.DB, query, id string, pub []byte) (int64, error) {
	var keyMs int64
	var current []byte
	if err := q.QueryRowContext(ctx, query, id).Scan(&keyMs, &current); err != nil {
		return 0, err
	}
	if !bytes.Equal(current, pub) {
		return 0, connect.NewError(connect.CodeUnavailable, errors.New("the key of the identity changed: ask again"))
	}
	return keyMs, nil
}

// maxKeyRecordWait is the longest wait for the time of a key record (issueAfter): the FSM rounds the record up to the
// next whole second of the leader; a longer wait is a clock of this node far behind, and the agent asks another node.
const maxKeyRecordWait = 3 * time.Second

// issueAfter returns the issue time of a certificate of a key with the record keyMs: not before the record (S-415),
// else oldServiceCerts or oldBridgeCerts blocks the new certificate at once. The time that the node gives to the CA
// is not enough: the signer process issues with its own clock (S-09, ADR-0057). So the node waits until its clock (the
// clock of its signer) is at the record; the record is at most about one second ahead (the FSM rounds it up to the
// next whole second), and an agent asks for the certificate right after the record.
func (s *Server) issueAfter(ctx context.Context, keyMs int64) (time.Time, error) {
	at := time.UnixMilli(keyMs)
	now := s.cfg.Now()
	if d := at.Sub(now); d > 0 {
		if d > maxKeyRecordWait {
			return time.Time{}, connect.NewError(connect.CodeUnavailable, fmt.Errorf("the record of the key is %v "+
				"ahead of the clock of this node: ask again", d.Round(time.Millisecond)))
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return time.Time{}, ctx.Err()
		case <-t.C:
		}
		if now = s.cfg.Now(); now.Before(at) {
			now = at // a CA in this process issues with this time
		}
	}
	return now, nil
}

// testHookKeyRead runs between the reads of the state in serviceCert and bridgeCert (only in tests): it can apply a
// new key record there, as the Raft log can at any time.
var testHookKeyRead func()

// serviceCert issues the certificate of a service identity of the device host. The lifetime is the lifetime of the
// certificates of the host (the entitlement), and never after the end of the service (plan 61 §5).
func (s *Server) serviceCert(ctx context.Context, host string, epoch uint64, identity string) ([]byte, error) {
	var device string
	var endMs int64
	err := s.cfg.State.QueryRowContext(ctx, `SELECT i.device_id, s.end_ms FROM service_identities i
		JOIN services s ON s.id = i.service_id WHERE i.id = ? AND i.removed_ms IS NULL`, identity).
		Scan(&device, &endMs)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && device != host) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this device is not the host of the service"))
	} else if err != nil {
		return nil, err
	}
	if testHookKeyRead != nil {
		testHookKeyRead()
	}
	e, err := statemodel.Entitlement(ctx, s.cfg.State, identity)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the service identity has no key, or "+
			"the service or its host is not active"))
	}
	keyMs, err := keyRecord(ctx, s.cfg.State, `SELECT nebula_key_ms, nebula_pubkey FROM service_identities WHERE id = ?`,
		identity, e.GetNebulaPubkey())
	if err != nil {
		return nil, err
	}
	var networks []netip.Prefix
	for _, p := range e.GetNetworks() {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		networks = append(networks, pr)
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, err
	}
	now, err := s.issueAfter(ctx, keyMs) // as S-415
	if err != nil {
		return nil, err
	}
	lifetime := min(time.Duration(e.GetMaxLifetimeMs())*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	if endMs > 0 {
		lifetime = min(lifetime, time.UnixMilli(endMs).Sub(now))
	}
	if lifetime < time.Minute {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the service ends"))
	}
	proof, err := s.proof(ctx, "operational", identity)
	if err != nil {
		return nil, err
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: e.GetName(), Networks: networks, Groups: e.GetGroups(),
		PublicKey: e.GetNebulaPubkey(), Lifetime: lifetime, Proof: proof}, now)
	if err != nil {
		s.metrics.certs.WithLabelValues("operational", "error").Inc()
		return nil, fmt.Errorf("issue the certificate of the service identity %s: %w", identity, err)
	}
	s.metrics.certs.WithLabelValues("operational", "ok").Inc()
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, err
	}
	if err := s.recordIssuedSubject(ctx, host, identity, epoch, "operational", e.GetGroups(), proof.Line,
		c.Fingerprint, c.NotBefore(), c.NotAfter(), now); err != nil {
		return nil, err
	}
	return pem, nil
}

// serviceConfigs returns the service identities of each host (by host ID) that are in the model (plan 61 §5, R-07):
// the Nebula configuration of the identity, the ports and the recorded key; with the identity of the caller (plan 64
// §6), the table of the callers.
func (s *Server) serviceConfigs(ctx context.Context, q querier, model *policy.Model, out *policy.Output,
	nebulaYAML func(policy.Host) ([]byte, error)) (map[string][]*apiv1.ServiceConfig, error) {
	var gate int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`,
		fsm.FeatureServiceIdentity).Scan(&gate); err != nil {
		return nil, err
	}
	res := map[string][]*apiv1.ServiceConfig{}
	for _, h := range model.Hosts {
		if h.Service == "" {
			continue
		}
		c := &apiv1.ServiceConfig{IdentityId: h.ID, ServiceId: h.Service, CertName: h.CertName, Ip4: h.IP4.String(),
			Ip6: h.IP6.String()}
		var host, ports, features string
		var identity bool
		if err := q.QueryRowContext(ctx, `SELECT i.device_id, i.nebula_pubkey, s.name, s.ports, s.end_ms,
				coalesce((SELECT p.features FROM device_postures p WHERE p.device_id = i.device_id), ''),
				`+qServiceIdentityOn+`
			FROM service_identities i JOIN services s ON s.id = i.service_id WHERE i.id = ?`, h.ID).
			Scan(&host, &c.NebulaPubkey, &c.Name, &ports, &c.EndMs, &features, &identity); err != nil {
			return nil, err
		}
		for _, l := range strings.Split(ports, "\n") {
			p, err := strconv.ParseUint(l, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("service %s: port %q: %w", h.Service, l, err)
			}
			c.Ports = append(c.Ports, uint32(p))
		}
		yml, err := nebulaYAML(h)
		if err != nil {
			return nil, err
		}
		c.NebulaConfig = yml
		// Plan 64 §7, §9: the table only with the gate, the capability of the host, and the option (or the audience
		// own of a device of a user: only the devices of the same user).
		if gate > 0 && slices.Contains(strings.Split(features, "\n"), devfeature.ServiceIdentity) &&
			(identity || h.OwnUser != "") {
			c.Identity = true
			only := ""
			if !identity {
				only = h.OwnUser
			}
			if c.Callers, err = serviceCallers(ctx, q, model, out.Hosts[h.ID], h.ID, only); err != nil {
				return nil, err
			}
		}
		res[host] = append(res[host], c) // model.Hosts has the identities sorted by ID
	}
	return res, nil
}

// qServiceIdentityOn is the option identity of the service s of the identity i (plan 64 §7): the option of a service
// of an admin; for a service of a device, the option of the offer of its profile, or for a device of a user (S-470):
// an offer of a group of its user has the option, and each group of the service is a group of such an offer (as
// identityFor in the state machine). An offer without the option gives no identity to its groups.
const qServiceIdentityOn = `CASE WHEN s.source = 'admin' THEN s.identity = 1 ELSE EXISTS (SELECT 1 FROM service_offers o
		JOIN devices od ON od.owner_profile_id = o.target_id WHERE o.network_id = s.network_id
			AND o.target_kind = 'profile' AND o.identity = 1 AND od.id = i.device_id)
		OR (EXISTS (SELECT 1 FROM service_offers o JOIN groups og ON og.id = o.target_id AND og.deleted_ms IS NULL
			JOIN user_groups oug ON oug.group_id = o.target_id JOIN devices od ON od.owner_user_id = oug.user_id
			WHERE o.network_id = s.network_id AND o.target_kind = 'group' AND o.identity = 1 AND od.id = i.device_id)
		AND NOT EXISTS (SELECT 1 FROM service_groups sg WHERE sg.service_id = s.id AND NOT EXISTS (SELECT 1
			FROM service_offers o JOIN groups og ON og.id = o.target_id AND og.deleted_ms IS NULL
			JOIN user_groups oug ON oug.group_id = o.target_id JOIN devices od ON od.owner_user_id = oug.user_id
			JOIN service_offer_groups osg ON osg.network_id = o.network_id AND osg.target_kind = o.target_kind
				AND osg.target_id = o.target_id AND osg.group_id = sg.group_id
			WHERE o.network_id = s.network_id AND o.target_kind = 'group' AND o.identity = 1 AND od.id = i.device_id)))
	END`

// serviceCallers returns the table of the callers of a service identity (plan 64 §6): each device and server node of
// the model that an inbound rule of the identity admits (a rule with a group or a host; not a rule with a CIDR), with
// its addresses, its names, the login of its user, the groups of the audience (the groups that a rule of the
// identity names, without u: and mg:) that it has, and its Nebula key. only: the login of the user whose devices are
// the only callers (the audience own without the option). A source without a recorded Nebula key is left out: it is
// unknown to the backend.
func serviceCallers(ctx context.Context, q querier, model *policy.Model, hc *policy.HostConfig, self, only string) (
	[]*apiv1.ServiceCaller, error) {
	if hc == nil {
		return nil, nil
	}
	audience := map[string]bool{}
	for _, r := range hc.Firewall.Inbound {
		if r.CIDR == "" && r.LocalCIDR == "" && r.Group != "" && !strings.HasPrefix(r.Group, "u:") &&
			!strings.HasPrefix(r.Group, "mg:") {
			audience[r.Group] = true
		}
	}
	var res []*apiv1.ServiceCaller
	for _, p := range model.Hosts {
		if p.ID == self || !p.Operational || p.Service != "" || p.Bridge != "" || (p.Device == "" && p.Node == "") ||
			!hc.Admits(p) {
			continue
		}
		c := &apiv1.ServiceCaller{Ip4: p.IP4.String(), Ip6: p.IP6.String(), CertName: p.CertName}
		for _, g := range p.Groups {
			if l, ok := strings.CutPrefix(g, "u:"); ok && p.Device != "" {
				c.Login = l
			} else if audience[g] {
				c.Groups = append(c.Groups, g)
			}
		}
		if only != "" && c.Login != only {
			continue
		}
		var err error
		if p.Device != "" {
			c.Kind, c.Name = "device", p.Device
			err = q.QueryRowContext(ctx, `SELECT nebula_pubkey FROM devices WHERE id = ?`, p.ID).Scan(&c.NebulaPubkey)
		} else {
			c.Kind, c.Name = "node", p.Node
			err = q.QueryRowContext(ctx, `SELECT nebula_pubkey FROM nodes WHERE id = ?`, p.ID).Scan(&c.NebulaPubkey)
		}
		if errors.Is(err, sql.ErrNoRows) || len(c.NebulaPubkey) == 0 {
			continue
		} else if err != nil {
			return nil, err
		}
		slices.Sort(c.Groups)
		res = append(res, c)
	}
	slices.SortFunc(res, func(a, b *apiv1.ServiceCaller) int { return strings.Compare(a.GetIp4(), b.GetIp4()) })
	return res, nil
}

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
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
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
	if wait := s.limits.renew.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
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
	now := s.cfg.Now()
	// As S-415: the issue time is not before the record of the current Nebula key, else oldServiceCerts blocks the
	// new certificate.
	if at := time.UnixMilli(keyMs); now.Before(at) {
		now = at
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
// the Nebula configuration of the identity, the ports and the recorded key.
func (s *Server) serviceConfigs(ctx context.Context, model *policy.Model,
	nebulaYAML func(policy.Host) ([]byte, error)) (map[string][]*apiv1.ServiceConfig, error) {
	out := map[string][]*apiv1.ServiceConfig{}
	for _, h := range model.Hosts {
		if h.Service == "" {
			continue
		}
		c := &apiv1.ServiceConfig{IdentityId: h.ID, ServiceId: h.Service, CertName: h.CertName, Ip4: h.IP4.String(),
			Ip6: h.IP6.String()}
		var host, ports string
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT i.device_id, i.nebula_pubkey, s.name, s.ports, s.end_ms
			FROM service_identities i JOIN services s ON s.id = i.service_id WHERE i.id = ?`, h.ID).
			Scan(&host, &c.NebulaPubkey, &c.Name, &ports, &c.EndMs); err != nil {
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
		out[host] = append(out[host], c) // model.Hosts has the identities sorted by ID
	}
	return out, nil
}

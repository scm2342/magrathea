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
		s.refundRefusal(id) // plan 68 §4.6: no token for the refusal
		return nil, err
	}
	pem, statement, err := s.serviceCert(ctx, id, d.keyEpoch, req.Msg.GetIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RenewServiceResponse{Cert: pem, ServiceidKey: statement}), nil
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
// certificates of the host (the entitlement), and never after the end of the service (plan 61 §5). With it, the
// statement of the signing key of the identity (plan 71 §3; nil: none).
func (s *Server) serviceCert(ctx context.Context, host string, epoch uint64, identity string) ([]byte,
	*signv1.Signed, error) {
	var device string
	var endMs int64
	err := s.cfg.State.QueryRowContext(ctx, `SELECT i.device_id, s.end_ms FROM service_identities i
		JOIN services s ON s.id = i.service_id WHERE i.id = ? AND i.removed_ms IS NULL`, identity).
		Scan(&device, &endMs)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && device != host) {
		return nil, nil, connect.NewError(connect.CodePermissionDenied, errors.New("this device is not the host of the service"))
	} else if err != nil {
		return nil, nil, err
	}
	if testHookKeyRead != nil {
		testHookKeyRead()
	}
	e, err := statemodel.Entitlement(ctx, s.cfg.State, identity)
	if err != nil {
		return nil, nil, err
	}
	if e == nil {
		return nil, nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the service identity has no key, or "+
			"the service or its host is not active"))
	}
	keyMs, err := keyRecord(ctx, s.cfg.State, `SELECT nebula_key_ms, nebula_pubkey FROM service_identities WHERE id = ?`,
		identity, e.GetNebulaPubkey())
	if err != nil {
		return nil, nil, err
	}
	var networks []netip.Prefix
	for _, p := range e.GetNetworks() {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, nil, err
		}
		networks = append(networks, pr)
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, nil, err
	}
	now, err := s.issueAfter(ctx, keyMs) // as S-415
	if err != nil {
		return nil, nil, err
	}
	lifetime := min(time.Duration(e.GetMaxLifetimeMs())*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	if endMs > 0 {
		lifetime = min(lifetime, time.UnixMilli(endMs).Sub(now))
	}
	if lifetime < time.Minute {
		return nil, nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the service ends"))
	}
	view, err := s.view(ctx)
	if err != nil {
		return nil, nil, err
	}
	idle, err := accessOf(ctx, view, host) // plan 68 §4.2: not after the end of the network access of the host
	if err != nil {
		return nil, nil, err
	}
	proof, err := s.proof(ctx, "operational", identity)
	if err != nil {
		return nil, nil, err
	}
	if proof.ServiceID, err = s.deviceServiceIDRequest(ctx, identity, e); err != nil {
		return nil, nil, err
	}
	c, err := issueCert(ca, pki.HostCertRequest{Name: e.GetName(), Networks: networks, Groups: e.GetGroups(),
		PublicKey: e.GetNebulaPubkey(), Lifetime: lifetime, Proof: proof}, now, idle)
	if err != nil {
		s.metrics.certs.WithLabelValues("operational", "error").Inc()
		return nil, nil, fmt.Errorf("issue the certificate of the service identity %s: %w", identity, err)
	}
	s.metrics.certs.WithLabelValues("operational", "ok").Inc()
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, nil, err
	}
	if err := s.recordIssuedSubject(ctx, host, identity, epoch, "operational", e.GetGroups(), proof.Line,
		c.Fingerprint, c.NotBefore(), c.NotAfter(), now); err != nil {
		return nil, nil, err
	}
	return pem, s.serviceIDKey(ctx, proof, c, e.GetNebulaPubkey()), nil
}

// serviceConfigs returns the service identities of each host (by host ID) that are in the model (plan 61 §5, R-07):
// the Nebula configuration of the identity, the ports and the recorded key; with the identity of the caller (plan 64
// §6), the table of the callers.
func (s *Server) serviceConfigs(ctx context.Context, q querier, model *policy.Model, out *policy.Output,
	nebulaYAML func(policy.Host) ([]byte, error)) (map[string][]*apiv1.ServiceConfig, map[string]identityState, error) {
	var gate int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`,
		fsm.FeatureServiceIdentity).Scan(&gate); err != nil {
		return nil, nil, err
	}
	signed, err := s.identitySignedOpen(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	var named bool // S-649: before the gate, the bundle of release 0.57 (the same agreement hash on all nodes)
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`,
		fsm.FeatureFixes058).Scan(&named); err != nil {
		return nil, nil, err
	}
	res := map[string][]*apiv1.ServiceConfig{}
	states := map[string]identityState{}
	var keys statemodel.CallerKeys // read at the first use: one query for all tables (S-530)
	for _, h := range model.Hosts {
		if h.Service == "" {
			continue
		}
		c := &apiv1.ServiceConfig{IdentityId: h.ID, ServiceId: h.Service, CertName: h.CertName, Ip4: h.IP4.String(),
			Ip6: h.IP6.String()}
		var host, ports, features string
		var identity, permitted bool
		var label string
		var signing []byte
		if err := q.QueryRowContext(ctx, `SELECT i.device_id, i.nebula_pubkey, s.name, s.ports, s.end_ms,
				coalesce((SELECT p.features FROM device_postures p WHERE p.device_id = i.device_id), ''),
				`+qServiceIdentityOn+`, `+qServiceIdentityPermitted+`, i.name, i.signing_pubkey
			FROM service_identities i JOIN services s ON s.id = i.service_id WHERE i.id = ?`, h.ID).
			Scan(&host, &c.NebulaPubkey, &c.Name, &ports, &c.EndMs, &features, &identity, &permitted,
				&label, &signing); err != nil {
			return nil, nil, err
		}
		for _, l := range strings.Split(ports, "\n") {
			p, err := strconv.ParseUint(l, 10, 16)
			if err != nil {
				return nil, nil, fmt.Errorf("service %s: port %q: %w", h.Service, l, err)
			}
			c.Ports = append(c.Ports, uint32(p))
		}
		yml, err := nebulaYAML(h)
		if err != nil {
			return nil, nil, err
		}
		c.NebulaConfig = yml
		if named {
			c.IdentityName = label // plan 74 step b: the field service of the identity on each transport
		}
		if signed {
			c.SigningPubkey, c.SignedService, c.SignedState = signing, label, signedStateOff
			if permitted {
				c.SignedState = signedStatePossible
			}
		}
		// Plan 64 §7, §9: the table only with the gate, a capability of the host (a unix socket or TCP), and the option
		// (or the audience own of a device of a user: only the devices of the same user).
		// Without the option and without the user of the audience own, there is no filter: no table (S-610).
		// Plan 74 step f: the effective identity, and the limit of the table (no cut).
		caps := strings.Split(features, "\n")
		switch {
		case !permitted || (!identity && h.OwnUser == ""):
		case gate == 0:
			states[h.ID] = identityState{state: identityWaits, waits: waitsGate, name: label, callers: -1}
		case !slices.Contains(caps, devfeature.ServiceIdentity) && !slices.Contains(caps, devfeature.ServiceIdentityTCP):
			states[h.ID] = identityState{state: identityWaits, waits: waitsCapability, name: label, callers: -1}
		default:
			only := ""
			if !identity {
				only = h.OwnUser
			}
			if keys == nil {
				if keys, err = statemodel.LoadCallerKeys(ctx, q); err != nil {
					return nil, nil, err
				}
			}
			if callers := keys.ServiceCallers(model, out.Hosts[h.ID], h.ID, only); len(callers) > fsm.MaxIdentityCallers {
				states[h.ID] = identityState{state: identityWaits, waits: waitsLimit, name: label, callers: len(callers)}
			} else {
				c.Identity, c.Callers = true, callers
				states[h.ID] = identityState{state: identityActive, name: label, callers: len(callers)}
			}
		}
		res[host] = append(res[host], c) // model.Hosts has the identities sorted by ID
	}
	return res, states, nil
}

// The states of the signed identity of a service for its host (plan 71 §5).
const (
	signedStatePossible = "possible"
	signedStateOff      = "identity-off"
)

// identitySignedOpen reports whether the gate of the signed identity for a TCP backend is enabled (plan 71 §5).
func (s *Server) identitySignedOpen(ctx context.Context, q querier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`,
		fsm.FeatureServiceIdentitySigned).Scan(&n)
	return n > 0, err
}

// deviceServiceIDRequest returns the request of the statement for the certificate of a service identity (plan 71 §3):
// nil when it has no signing key, the gate is not enabled, or the service does not give the identity to its backend.
func (s *Server) deviceServiceIDRequest(ctx context.Context, identity string, e *raftv1.Entitlement) (*pki.ServiceIDRequest, error) {
	if len(e.GetSigningPubkey()) == 0 {
		return nil, nil
	}
	if open, err := s.identitySignedOpen(ctx, s.cfg.State); err != nil || !open {
		return nil, err
	}
	var permitted bool
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT `+qServiceIdentityPermitted+` FROM service_identities i
		JOIN services s ON s.id = i.service_id WHERE i.id = ?`, identity).Scan(&permitted); err != nil || !permitted {
		return nil, err
	}
	return &pki.ServiceIDRequest{SigningPubkey: e.GetSigningPubkey(), Service: e.GetK8SService(),
		PublicationID: e.GetK8SPublicationId()}, nil
}

// qServiceIdentityPermitted is the one condition of the identity of the caller for the service s of the identity i: the
// option, or the audience own with its rule: the flag alone stays when the offer loses own or the user leaves the group
// (S-610). The table of the callers, the statement of the signing key and the state use it.
const qServiceIdentityPermitted = `(` + qServiceIdentityOn + ` OR (s.source = 'device' AND s.own = 1 AND EXISTS (SELECT 1
	FROM devices d WHERE d.id = i.device_id AND ` + statemodel.ServiceOwnRule + `)))`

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

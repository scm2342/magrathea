package server

// The end of the network access (plan 68 §4.2, question 593, ADR-0099): after the gate check/session-limit, no
// certificate of a device is valid after the due time of its confirmation. One helper (issueCert) caps each
// certificate of a device; TestAccessCapOnePath fails when a path calls the CA without it.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"

	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/statemodel"
)

const (
	// accessMargin: checkIdle refuses the operational certificate when less than this time remains before the due
	// time (plan 68 §4.2, SEC-10): a certificate of a few minutes is not worth a renewal.
	accessMargin = 10 * time.Minute
	// accessMinimum: a capped lifetime under this time gives no certificate (issue gives only the bootstrap
	// certificate).
	accessMinimum = time.Minute
)

// errIdleRefusal marks a refusal of checkIdle or of the cap: the node takes no token of the rate limit for it
// (plan 68 §4.6, SEC-08).
var errIdleRefusal = errors.New("refused by the limits of the device")

// idleError is the error of a refusal by the limits: FailedPrecondition with the reason (the text starts with a
// machine-readable word: idle, confirmation due, access-ending, access-ended).
func idleError(why string) error {
	return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%s%w", why, idleMark{}))
}

// idleMark adds errIdleRefusal to the chain of an error without a change of its text.
type idleMark struct{}

func (idleMark) Error() string        { return "" }
func (idleMark) Is(target error) bool { return target == errIdleRefusal }

// isIdleRefusal reports whether err is a refusal by the limits of the device.
func isIdleRefusal(err error) bool { return errors.Is(err, errIdleRefusal) }

// capLifetime caps the lifetime of a certificate of a device at the end of its network access. ok is false when less
// than accessMinimum remains: then the device gets no such certificate.
func capLifetime(idle *statemodel.Idle, lifetime time.Duration, now time.Time) (time.Duration, bool) {
	end := idle.AccessEndMs()
	if end == 0 {
		return lifetime, true
	}
	lifetime = min(lifetime, time.UnixMilli(end).Sub(now))
	return lifetime, lifetime >= accessMinimum
}

// issueCert issues a certificate of a device with ca: the one path to the CA for a device (plan 68 §4.2). idle are
// the limits of the device (nil: no limits, for example the bootstrap certificate or an unmanaged device); the
// lifetime of the request ends at the end of the network access at the latest.
func issueCert(ca pki.Issuer, req pki.HostCertRequest, now time.Time, idle *statemodel.Idle) (cert.Certificate, error) {
	lifetime, ok := capLifetime(idle, req.Lifetime, now)
	if !ok {
		return nil, idleError("access-ended: the network access of this device ended; the owner must log in on it")
	}
	req.Lifetime = lifetime
	return ca.Issue(req, now)
}

// accessOf returns the limits of a device from q (the state, or the view with the local queue).
func accessOf(ctx context.Context, q statemodel.Querier, deviceID string) (*statemodel.Idle, error) {
	return statemodel.DeviceIdle(ctx, q, deviceID)
}

// limitsBefore returns the limits of the devices of the users before a change of the memberships by an IdP (the
// identity rules or SCIM: not a change set); nil before the gate check/session-limit, with an empty list of users, or
// on an error. S-559: only the users that the change can affect; a nil list: all devices of the network.
func (s *Server) limitsBefore(ctx context.Context, users []string) map[string]*statemodel.Idle {
	if users != nil && len(users) == 0 {
		return nil
	}
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, statemodel.FeatureSessionLimit); err != nil || !on {
		return nil
	}
	m, err := s.usersIdle(ctx, users)
	if err != nil {
		s.log.Warn("the limits before a change of the IdP", "error", err)
		return nil
	}
	return m
}

// limitScopeUsers: above this number of users, usersIdle reads the limits of all devices of the network at once (one
// query), not of each user.
const limitScopeUsers = 100

// usersIdle returns the limits of the devices of the users (nil: of all devices of the network).
func (s *Server) usersIdle(ctx context.Context, users []string) (map[string]*statemodel.Idle, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	if users == nil || len(users) > limitScopeUsers {
		if s.limitScopeHook != nil {
			s.limitScopeHook("")
		}
		return statemodel.NetworkIdle(ctx, s.cfg.State, n.id, "")
	}
	out := map[string]*statemodel.Idle{}
	for _, u := range users {
		if u == "" {
			continue
		}
		if s.limitScopeHook != nil {
			s.limitScopeHook(u)
		}
		m, err := statemodel.NetworkIdle(ctx, s.cfg.State, n.id, u)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, m)
	}
	return out, nil
}

// limitsLonger compares the limits after a change of the memberships by an IdP with before (plan 68 §4.1, SEC-06):
// each limit of a user device that got longer is an audit event device.limit_longer and counts in the metric
// magrathea_device_limit_longer_total. The IdP is trusted for the groups; the admin sees the effect. by: idp or scim.
func (s *Server) limitsLonger(ctx context.Context, actor, by string, users []string, before map[string]*statemodel.Idle) {
	if before == nil {
		return
	}
	after, err := s.usersIdle(ctx, users)
	if err != nil {
		s.log.Warn("the limits after a change of the IdP", "error", err)
		return
	}
	for id, a := range after {
		b := before[id]
		if b == nil || !a.UserDevice {
			continue
		}
		for _, l := range []struct {
			what               string
			old, now           time.Duration
			oldLayer, newLayer string
		}{{"idle", b.Idle, a.Idle, b.IdleLayer, a.IdleLayer},
			{"confirmation", b.Confirm, a.Confirm, b.ConfirmLayer, a.ConfirmLayer}} {
			if !limitLonger(l.now, l.old) {
				continue
			}
			s.metrics.limitLonger.WithLabelValues(by).Inc()
			s.log.Info("a limit of a device got longer through the IdP", "device", id, "limit", l.what, "old", l.old,
				"new", l.now, "layer", l.newLayer)
			s.audit(ctx, actor, auditLimitLonger, id, map[string]any{"limit": l.what, "old_ms": l.old.Milliseconds(),
				"new_ms": l.now.Milliseconds(), "old_layer": l.oldLayer, "new_layer": l.newLayer, "by": by})
			s.recordAlertAsync(fsm.EventLimitLonger, id) // S-567
		}
	}
}

// limitLonger reports whether the limit now is longer than old (0: off, the longest).
func limitLonger(now, old time.Duration) bool {
	return old > 0 && (now == 0 || now > old)
}

package server

// The end of the network access (plan 68 §4.2, question 593, ADR-0099): after the gate check/session-limit, no
// certificate of a device is valid after the due time of its confirmation. One helper (issueCert) caps each
// certificate of a device; TestAccessCapOnePath fails when a path calls the CA without it.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"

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

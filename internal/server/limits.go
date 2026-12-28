package server

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/ratelimit"
)

// Limits are the rate limits of the API (plans/02, ADR-0027). The data is in memory on each node (plans/07).
type Limits struct {
	// Login, step-up (password, TOTP, recovery codes): increasing delays for each user and each source address.
	// No lockout (question 48).
	LoginFree           int
	LoginBase, LoginMax time.Duration
	// AlertFailures: a warning in the log at each multiple of this number of failures of one key.
	AlertFailures int
	// Argon2Parallel is the number of parallel argon2id operations (64 MiB each).
	Argon2Parallel int

	// Enrollment (an open endpoint): a token bucket and increasing delays after failures for each source
	// address, and a token bucket for each token (plans/07: profile tokens have a rate limit).
	EnrollBurst           int
	EnrollEvery           time.Duration
	EnrollFree            int
	EnrollBase, EnrollMax time.Duration
	TokenBurst            int
	TokenEvery            time.Duration

	// Renewal (also the fallback renewal with the bootstrap certificate): a token bucket for each device. The audit
	// events that a device reports (configuration rollbacks) have a separate bucket with the same values.
	RenewBurst int
	RenewEvery time.Duration

	// Change sets and approvals (S-316, SR-2026-12-14): a token bucket for each user, so that one user can not grow
	// the state of all nodes in a loop.
	ChangeBurst int
	ChangeEvery time.Duration
}

// DefaultLimits are the defaults of the rate limits (plans/02).
func DefaultLimits() Limits {
	return Limits{
		LoginFree: 3, LoginBase: time.Second, LoginMax: time.Minute, AlertFailures: 20, Argon2Parallel: 2,
		EnrollBurst: 20, EnrollEvery: 30 * time.Second, EnrollFree: 5, EnrollBase: time.Second, EnrollMax: 5 * time.Minute,
		TokenBurst: 50, TokenEvery: 10 * time.Second,
		RenewBurst: 10, RenewEvery: 6 * time.Minute,
		ChangeBurst: 120, ChangeEvery: time.Second,
	}
}

// refundRefusal gives back the renewal token of a refusal by the limits (plan 68 §4.6), at most the refunds of the
// bucket refusals (S-554).
func (s *Server) refundRefusal(device string) {
	if s.limits.refusals.Allow(device, s.cfg.Now()) == 0 {
		s.limits.renew.Refund(device)
	}
}

// forget is the time after which the limiters forget a key without attempts.
const forget = time.Hour

type limiters struct {
	cfg                                  Limits
	loginUser, loginSource, enrollSource *ratelimit.Backoff
	enroll, token, renew, report         *ratelimit.Bucket
	refusals                             *ratelimit.Bucket // the refunds of a refusal by the limits (S-554)
	requests                             *ratelimit.Bucket // the service requests of a host (S-465)
	requestsSafe                         *ratelimit.Bucket // the stops and removals of a host (S-475)
	debugSession, debugQuery             *ratelimit.Bucket // release 0.17: for each device, for each debugger
	reportRead                           *ratelimit.Bucket // release 0.53 (plan 65 §4): the reads of each reader
	reportStats                          *ratelimit.Bucket // the reads of the statistics of each reader (S-504)
	manifests                            *ratelimit.Bucket // the open GetNetworkManifests, for each source (S-04)
	refusedLog                           *ratelimit.Bucket // the log lines of refused requests, for each source (S-590)
	notReadyLog                          *ratelimit.Bucket // the log lines of /readyz on the API port (S-597)
	changes                              *ratelimit.Bucket // change sets and approvals, for each user (S-316)
	// Kubernetes (plan 56 §5.2): the refused calls of each source address (S-340: only the refused ones); the calls of
	// the operator of each cluster and the enrollments of each publication.
	k8sSource, k8sCluster, k8sEnroll *ratelimit.Bucket
	k8sNames                         *ratelimit.Bucket // plan 59 §3.1: the requests that change only names
	k8sAudit                         *ratelimit.Bucket // the audit events of refused tokens, for each cluster (S-341)
	argon2                           ratelimit.Sem
}

func newLimiters(l Limits) *limiters {
	return &limiters{
		cfg:          l,
		loginUser:    &ratelimit.Backoff{Free: l.LoginFree, Base: l.LoginBase, Max: l.LoginMax, Forget: forget},
		loginSource:  &ratelimit.Backoff{Free: l.LoginFree, Base: l.LoginBase, Max: l.LoginMax, Forget: forget},
		enrollSource: &ratelimit.Backoff{Free: l.EnrollFree, Base: l.EnrollBase, Max: l.EnrollMax, Forget: forget},
		enroll:       &ratelimit.Bucket{Burst: l.EnrollBurst, Every: l.EnrollEvery},
		refusedLog:   &ratelimit.Bucket{Burst: 1, Every: refusedLogEvery},
		notReadyLog:  &ratelimit.Bucket{Burst: 1, Every: time.Minute},
		token:        &ratelimit.Bucket{Burst: l.TokenBurst, Every: l.TokenEvery},
		renew:        &ratelimit.Bucket{Burst: l.RenewBurst, Every: l.RenewEvery},
		// S-554 (SR-2026-12-26): a refusal by the limits gives the token of the renewal back (plan 68 §4.6, SEC-08),
		// but only from this bucket (two bursts, one each 30 seconds by default): a device that asks in a loop after
		// the end of its network access reaches the rate limit. The agent asks at most each 10 minutes.
		refusals: &ratelimit.Bucket{Burst: 2 * l.RenewBurst, Every: l.RenewEvery / 12},
		report:   &ratelimit.Bucket{Burst: l.RenewBurst, Every: l.RenewEvery},
		// S-465: the requests of the user on a host (publish, start, stop) have their own budget: the automatic
		// renewals do not use it. The state machine also limits the rate of the requests (plan 61 §4.3).
		requests: &ratelimit.Bucket{Burst: l.RenewBurst, Every: l.RenewEvery},
		// S-475: a stop and a removal are the safe direction (S-434): a flood of other requests does not use their
		// budget. Each request is an entry of the log, so they keep a limit of their own.
		requestsSafe: &ratelimit.Bucket{Burst: l.RenewBurst, Every: l.RenewEvery},
		// The debug sessions of a device: the values of the renewal; the queries of a debugger: those of a token.
		debugSession: &ratelimit.Bucket{Burst: l.RenewBurst, Every: l.RenewEvery},
		debugQuery:   &ratelimit.Bucket{Burst: l.TokenBurst, Every: l.TokenEvery},
		reportRead:   &ratelimit.Bucket{Burst: l.TokenBurst, Every: l.TokenEvery},
		reportStats:  &ratelimit.Bucket{Burst: l.TokenBurst, Every: l.TokenEvery},
		// The open manifest chain (S-04 of the review of 2026-11-29): more than the enrollment, because the devices
		// behind one NAT ask for it after a restore (the rediscovery of the agents).
		manifests: &ratelimit.Bucket{Burst: 60, Every: time.Second},
		changes:   &ratelimit.Bucket{Burst: l.ChangeBurst, Every: l.ChangeEvery},
		// Plan 56 §5.2: 30 calls in a minute for each source; 120 calls in an hour for each cluster; 6 enrollments in
		// an hour for each publication.
		k8sSource:  &ratelimit.Bucket{Burst: 30, Every: 2 * time.Second},
		k8sCluster: &ratelimit.Bucket{Burst: 120, Every: 30 * time.Second},
		k8sEnroll:  &ratelimit.Bucket{Burst: 6, Every: 10 * time.Minute},
		// Plan 59 §3.1: 60 requests in an hour for each cluster that change only the names of a publication, so that the
		// changes of routes do not use the budget of the Services.
		k8sNames: &ratelimit.Bucket{Burst: 60, Every: time.Minute},
		// S-341, S-348 (SR-2026-12-15): 10 audit events of refused tokens in an hour for each cluster and kind.
		k8sAudit: &ratelimit.Bucket{Burst: 10, Every: 6 * time.Minute},
		argon2:   ratelimit.NewSem(l.Argon2Parallel),
	}
}

// changeLimit is the rate limit of the change sets and the approvals of a user (S-316, SR-2026-12-14).
func (s *Server) changeLimit(user string) error {
	if wait := s.limits.changes.Allow(user, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("change").Inc()
		return tooMany(wait)
	}
	return nil
}

// tooMany is the error of a rate limit, with the time to wait (also in the Retry-After header).
func tooMany(wait time.Duration) error {
	secs := int(math.Ceil(wait.Seconds()))
	err := connect.NewError(connect.CodeResourceExhausted, fmt.Errorf("too many attempts: try again in %d s", secs))
	err.Meta().Set("Retry-After", fmt.Sprint(secs))
	return err
}

// sourceKey is the rate-limit key of a remote address ("host:port").
func sourceKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "?"
	}
	return ratelimit.SourceKey(addr)
}

// attempt is one attempt under one or more Backoff limits.
type attempt struct {
	keys []backoffKey
	now  func() time.Time
}

type backoffKey struct {
	b   *ratelimit.Backoff
	key string
}

// beginAttempt starts an attempt for all keys, or returns the rate-limit error.
func beginAttempt(now func() time.Time, keys ...backoffKey) (*attempt, error) {
	t := now()
	for i, k := range keys {
		if wait := k.b.Begin(k.key, t); wait > 0 {
			for _, p := range keys[:i] {
				p.b.Abort(p.key)
			}
			return nil, tooMany(wait)
		}
	}
	return &attempt{keys: keys, now: now}, nil
}

// end records the result: err nil is a success; failure tells whether the error was a failure (for example,
// a wrong password). Other errors (for example, the cluster is not available) are neither. It returns the highest
// number of failures of the keys.
func (a *attempt) end(err error, failure bool) int {
	n := 0
	for _, k := range a.keys {
		switch {
		case err == nil:
			k.b.Done(k.key, true, a.now())
		case failure:
			n = max(n, k.b.Done(k.key, false, a.now()))
		default:
			k.b.Abort(k.key)
		}
	}
	return n
}

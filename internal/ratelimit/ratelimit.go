// Package ratelimit has the rate limits of the API (plans/02, ADR-0027): increasing delays after failures
// (Backoff), token buckets (Bucket) and a limit on parallel work (Sem). The data is in memory and node-local
// (plans/07). All types are safe for concurrent use.
package ratelimit

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// DefaultMaxKeys is the default number of keys of one limiter. When it is full, the limiter removes old entries,
// and then a random entry. Thus, the memory has a limit.
const DefaultMaxKeys = 65536

// SourceKey is the key of a source address: an IPv4 address, or the /64 network of an IPv6 address (one host
// usually has a full /64).
func SourceKey(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

// Backoff gives increasing delays after failures. The first Free failures have no delay. After that, failure n
// (n > Free) makes the next attempt wait Base·2^(n-Free-1), at most Max. There is no lockout: after the delay, one
// more attempt is possible (plans/02, question 48).
//
// Each attempt reserves its delay at Begin, so parallel attempts can not pass the delay. A success (Done with ok)
// removes the key. A key without attempts for Forget is removed.
type Backoff struct {
	Free    int
	Base    time.Duration
	Max     time.Duration
	Forget  time.Duration
	MaxKeys int // default DefaultMaxKeys

	mu sync.Mutex
	m  map[string]*backoffEntry
}

type backoffEntry struct {
	failures, inflight int
	last, next         time.Time
}

func (b *Backoff) delay(n int) time.Duration {
	if n <= 0 {
		return 0
	}
	d := b.Base
	for i := 1; i < n; i++ {
		d *= 2
		if d >= b.Max {
			return b.Max
		}
	}
	return min(d, b.Max)
}

// Begin starts an attempt for key. It returns 0 if the attempt can start; then the caller must call Done. Else it
// returns the time to wait.
func (b *Backoff) Begin(key string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entry(key, now)
	n := e.failures + e.inflight
	if n >= b.Free && now.Before(e.next) {
		return e.next.Sub(now)
	}
	e.inflight++
	e.last = now
	if n >= b.Free {
		e.next = now.Add(b.delay(n + 1 - b.Free))
	}
	return 0
}

// Done ends an attempt. It returns the number of failures of the key (0 after a success).
func (b *Backoff) Done(key string, ok bool, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, found := b.m[key]
	if !found {
		if ok {
			return 0
		}
		e = b.entry(key, now)
		e.inflight++
	}
	e.inflight = max(0, e.inflight-1)
	if ok {
		delete(b.m, key)
		return 0
	}
	e.failures++
	e.last = now
	if e.failures > b.Free {
		e.next = later(e.next, now.Add(b.delay(e.failures-b.Free)))
	}
	return e.failures
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (b *Backoff) entry(key string, now time.Time) *backoffEntry {
	if b.m == nil {
		b.m = map[string]*backoffEntry{}
	}
	e, ok := b.m[key]
	if ok && e.inflight == 0 && now.Sub(e.last) > b.Forget && !now.Before(e.next) {
		delete(b.m, key)
		ok = false
	}
	if !ok {
		makeRoom(b.m, b.MaxKeys, func(e *backoffEntry) bool {
			return e.inflight == 0 && now.Sub(e.last) > b.Forget && !now.Before(e.next)
		})
		e = &backoffEntry{}
		b.m[key] = e
	}
	return e
}

// Len returns the number of keys (for tests and metrics).
func (b *Backoff) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

// makeRoom removes stale entries when m is full, and then random entries.
func makeRoom[V any](m map[string]V, maxKeys int, stale func(V) bool) {
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	if len(m) < maxKeys {
		return
	}
	for k, v := range m {
		if stale(v) {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) < maxKeys {
			break
		}
		delete(m, k)
	}
}

// Bucket is a token bucket for each key: Burst requests at once, then one request each Every.
type Bucket struct {
	Burst   int
	Every   time.Duration
	MaxKeys int // default DefaultMaxKeys

	mu sync.Mutex
	m  map[string]*bucketEntry
}

type bucketEntry struct {
	tokens float64
	last   time.Time
}

// Allow takes one token of key. It returns 0, or the time until the next token when the bucket is empty.
func (b *Bucket) Allow(key string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]*bucketEntry{}
	}
	e, ok := b.m[key]
	if !ok {
		full := time.Duration(b.Burst) * b.Every
		makeRoom(b.m, b.MaxKeys, func(e *bucketEntry) bool { return now.Sub(e.last) >= full })
		e = &bucketEntry{tokens: float64(b.Burst), last: now}
		b.m[key] = e
	}
	if el := now.Sub(e.last); el > 0 {
		e.tokens = min(float64(b.Burst), e.tokens+float64(el)/float64(b.Every))
		e.last = now
	}
	if e.tokens < 1 {
		return time.Duration((1 - e.tokens) * float64(b.Every))
	}
	e.tokens--
	return 0
}

// Refund gives back the token of a request that did not count (for example, a renewal that the node refused because
// the confirmation of the device is due: plan 68 §4.6). The bucket stays at most full.
func (b *Bucket) Refund(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.m[key]; ok {
		e.tokens = min(float64(b.Burst), e.tokens+1)
	}
}

// Sem limits parallel work (for example, argon2id: plans/02).
type Sem chan struct{}

// NewSem returns a limit of n parallel operations.
func NewSem(n int) Sem { return make(Sem, max(1, n)) }

// Acquire waits for a free place, or for the end of ctx.
func (s Sem) Acquire(ctx context.Context) error {
	select {
	case s <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Release frees a place.
func (s Sem) Release() { <-s }

// Abort ends an attempt that was not a success and not a failure (for example, the cluster was not available,
// or another limit refused the request). A delay that Begin reserved stays.
func (b *Backoff) Abort(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.m[key]; ok {
		e.inflight = max(0, e.inflight-1)
	}
}

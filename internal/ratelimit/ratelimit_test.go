package ratelimit

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var t0 = time.Unix(1_800_000_000, 0)

func TestBackoffDelays(t *testing.T) {
	b := &Backoff{Free: 2, Base: time.Second, Max: 8 * time.Second, Forget: time.Hour}
	now := t0
	var waits []time.Duration
	for i := 0; i < 7; i++ {
		if w := b.Begin("u", now); w != 0 {
			waits = append(waits, w)
			now = now.Add(w)
			if b.Begin("u", now) != 0 {
				t.Fatalf("attempt %d: still waiting after the delay", i)
			}
		} else {
			waits = append(waits, 0)
		}
		if n := b.Done("u", false, now); n != i+1 {
			t.Fatalf("failures = %d, want %d", n, i+1)
		}
	}
	want := []time.Duration{0, 0, 0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Errorf("waits %v, want %v", waits, want)
	}
	// The maximum, and no lockout: after Max, one more attempt.
	if w := b.Begin("u", now); w != 8*time.Second {
		t.Errorf("wait %v, want the maximum", w)
	}
	if b.Begin("u", now.Add(8*time.Second)) != 0 {
		t.Error("lockout: no attempt after the maximum delay")
	}
	b.Done("u", true, now)
	if b.Len() != 0 || b.Begin("u", now) != 0 {
		t.Error("a success did not remove the key")
	}
	// Other keys are independent; old keys are forgotten.
	b.Done("u", false, now)
	if b.Begin("v", now) != 0 {
		t.Error("other key delayed")
	}
	b.Done("v", true, now)
	for i := 0; i < 5; i++ {
		b.Begin("w", now)
		b.Done("w", false, now)
	}
	if b.Begin("w", now.Add(2*time.Hour)) != 0 {
		t.Error("an old key is not forgotten")
	}
}

// TestBackoffParallel: parallel attempts can not pass the delay (each attempt reserves its delay).
func TestBackoffParallel(t *testing.T) {
	b := &Backoff{Free: 3, Base: time.Minute, Max: time.Hour, Forget: time.Hour}
	var wg sync.WaitGroup
	var mu sync.Mutex
	started := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.Begin("u", t0) == 0 {
				mu.Lock()
				started++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if started != 4 { // three free attempts, and the first delayed one at once
		t.Errorf("%d parallel attempts started, want 4", started)
	}
}

func TestBucket(t *testing.T) {
	b := &Bucket{Burst: 3, Every: 10 * time.Second}
	for i := 0; i < 3; i++ {
		if b.Allow("a", t0) != 0 {
			t.Fatalf("burst request %d refused", i)
		}
	}
	if w := b.Allow("a", t0); w != 10*time.Second {
		t.Errorf("wait %v", w)
	}
	if b.Allow("b", t0) != 0 {
		t.Error("other key refused")
	}
	if b.Allow("a", t0.Add(10*time.Second)) != 0 || b.Allow("a", t0.Add(10*time.Second)) == 0 {
		t.Error("refill: want one token after Every")
	}
	if b.Allow("a", t0.Add(time.Hour)) != 0 {
		t.Error("refill after a long time")
	}
}

func TestMaxKeys(t *testing.T) {
	b := &Bucket{Burst: 1, Every: time.Hour, MaxKeys: 10}
	bo := &Backoff{Free: 0, Base: time.Hour, Max: time.Hour, Forget: time.Hour, MaxKeys: 10}
	for i := 0; i < 1000; i++ {
		b.Allow(fmt.Sprint(i), t0)
		bo.Begin(fmt.Sprint(i), t0)
		bo.Done(fmt.Sprint(i), false, t0)
	}
	if len(b.m) > 10 || bo.Len() > 10 {
		t.Errorf("keys: %d, %d", len(b.m), bo.Len())
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                 "192.0.2.7",
		"::ffff:192.0.2.7":          "192.0.2.7",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::9": "2001:db8:1:2::/64",
	} {
		if got := SourceKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestSem(t *testing.T) {
	s := NewSem(1)
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if s.Acquire(ctx) == nil {
		t.Error("second acquire without a release")
	}
	s.Release()
	if err := s.Acquire(context.Background()); err != nil {
		t.Error(err)
	}
}

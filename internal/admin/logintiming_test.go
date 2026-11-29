package admin

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
)

// TestLoginTimingUnknown (S-05 of the review of 2026-11-29): a login with an unknown name takes the time of the
// Argon2id check too, so that the time does not show which logins exist. The fixed cost of a request (about 200 ms
// here) hides the check in one try; the test compares the minimums of 7 tries of each kind with the time of one
// Argon2id check: the difference of the minimums must be less than a quarter of it.
func TestLoginTimingUnknown(t *testing.T) {
	limits := server.DefaultLimits()
	limits.LoginFree = 1000 // no delays between the tries
	c := ownerNodeOpts(t, nil, func(o *servernode.RunOptions) { o.Limits = &limits }).c
	ctx := context.Background()
	seed, _ := credential.NewTOTPSeed(rand.Reader)
	if _, err := c.SetCredentials(ctx, Credentials{Password: "correct horse battery staple", TOTPSeed: seed,
		TOTPCode: code(seed, 0)}); err != nil {
		t.Fatal(err)
	}
	h, err := credential.HashPassword("a password of the test", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The minimum of several runs: load adds time, it never takes it away (the full check runs 6 builds at once).
	argon := time.Hour
	for range 3 {
		start := time.Now()
		credential.VerifyPassword(h, "another password")
		argon = min(argon, time.Since(start))
	}
	timed := func(login string) time.Duration {
		start := time.Now()
		if err := c.Login(ctx, login, "a wrong password!", code(seed, 1), ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("login %s: %v", login, err)
		}
		return time.Since(start)
	}
	known, unknown := time.Hour, time.Hour
	for range 7 { // alternately: a phase of load hits both
		known, unknown = min(known, timed("alice")), min(unknown, timed("nobody"))
	}
	t.Logf("one Argon2id check: %v; a wrong password: %v; an unknown login: %v (the minimums)", argon, known, unknown)
	if known-unknown > argon/4 {
		t.Errorf("an unknown login is %v faster than a wrong password (one Argon2id check: %v): the time shows which "+
			"logins exist", known-unknown, argon)
	}
}

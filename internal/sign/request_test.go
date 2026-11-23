package sign

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

func setup(t *testing.T) (Signer, *RequestVerifier, *fakeClock, func(KeyID) (PublicKey, bool)) {
	t.Helper()
	s := newSigner(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	v, err := NewRequestVerifier(RequestVerifierConfig{Node: "node_a", Now: clk.Now, MaxPerKey: 5})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(id KeyID) (PublicKey, bool) {
		if id == s.Public().ID() {
			return s.Public(), true
		}
		return PublicKey{}, false
	}
	return s, v, clk, lookup
}

func TestRequestRoundTripAndReplay(t *testing.T) {
	s, v, clk, lookup := setup(t)
	h, err := SignRequest(s, "POST", "/magrathea.api.v1.AgentService/Renew", "node_a", "", []byte("body"), clk.t, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(h, "POST", "/magrathea.api.v1.AgentService/Renew", []byte("body"), lookup)
	if err != nil || got.KeyID != s.Public().ID() || got.OSUser != "" {
		t.Fatalf("Verify = %v, %v", got, err)
	}
	if _, err := v.Verify(h, "POST", "/magrathea.api.v1.AgentService/Renew", []byte("body"), lookup); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
	// A replay at the end of the permitted clock difference is still refused (window >= 2 × skew).
	clk.t = clk.t.Add(5 * time.Minute)
	if _, err := v.Verify(h, "POST", "/magrathea.api.v1.AgentService/Renew", []byte("body"), lookup); !errors.Is(err, ErrReplay) {
		t.Fatalf("late replay accepted: %v", err)
	}
}

func TestRequestRejections(t *testing.T) {
	s, v, clk, lookup := setup(t)
	path := "/magrathea.api.v1.AgentService/Renew"
	sign := func(node string, at time.Time) string {
		h, err := SignRequest(s, "POST", path, node, "", []byte("body"), at, nil)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	cases := []struct {
		name   string
		header string
		path   string
		body   string
		want   error
	}{
		{"old", sign("node_a", clk.t.Add(-6*time.Minute)), path, "body", ErrClock},
		{"future", sign("node_a", clk.t.Add(6*time.Minute)), path, "body", ErrClock},
		{"other node", sign("node_b", clk.t), path, "body", ErrWrongNode},
		{"changed body", sign("node_a", clk.t), path, "bodx", ErrBadSignature},
		{"changed path", sign("node_a", clk.t), "/magrathea.api.v1.AdminService/ListUsers", "body", ErrBadSignature},
		{"garbage", "v=1;k=x", path, "body", ErrBadHeader},
	}
	for _, c := range cases {
		if _, err := v.Verify(c.header, "POST", c.path, []byte(c.body), lookup); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	other := newSigner(t)
	h, _ := SignRequest(other, "POST", path, "node_a", "", []byte("body"), clk.t, nil)
	if _, err := v.Verify(h, "POST", path, []byte("body"), lookup); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
}

func TestBadSignatureDoesNotStoreNonce(t *testing.T) {
	s, v, clk, lookup := setup(t)
	path := "/p"
	h, _ := SignRequest(s, "POST", path, "node_a", "", []byte("body"), clk.t, nil)
	if _, err := v.Verify(h, "POST", path, []byte("bodx"), lookup); !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
	if _, err := v.Verify(h, "POST", path, []byte("body"), lookup); err != nil {
		t.Fatalf("the nonce of an invalid request was stored: %v", err)
	}
}

func TestRateLimitPerKey(t *testing.T) {
	s, v, clk, lookup := setup(t)
	for i := range 6 {
		h, _ := SignRequest(s, "POST", "/p", "node_a", "", nil, clk.t, nil)
		_, err := v.Verify(h, "POST", "/p", nil, lookup)
		if i < 5 && err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if i == 5 && !errors.Is(err, ErrRateLimit) {
			t.Fatalf("request %d: %v, want rate limit", i, err)
		}
	}
	clk.t = clk.t.Add(11 * time.Minute)
	h, _ := SignRequest(s, "POST", "/p", "node_a", "", nil, clk.t, nil)
	if _, err := v.Verify(h, "POST", "/p", nil, lookup); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// TestOSUser: the operating-system user is in the signature (plans/13): another user is a bad signature.
func TestOSUser(t *testing.T) {
	s, v, clk, lookup := setup(t)
	h, err := SignRequest(s, "POST", "/p", "node_a", "alice", nil, clk.t, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRequestHeader(h)
	if err != nil || parsed.OSUser != "alice" {
		t.Fatalf("header %+v, %v", parsed, err)
	}
	parsed.OSUser = "mallory"
	if _, err := v.Verify(parsed.String(), "POST", "/p", nil, lookup); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changed os user: %v", err)
	}
	if got, err := v.Verify(h, "POST", "/p", nil, lookup); err != nil || got.OSUser != "alice" {
		t.Errorf("Verify = %+v, %v", got, err)
	}
	if _, err := SignRequest(s, "POST", "/p", "node_a", strings.Repeat("x", 65), nil, clk.t, nil); err == nil {
		t.Error("too long os user accepted")
	}
}

func TestVerifierConfigValidation(t *testing.T) {
	if _, err := NewRequestVerifier(RequestVerifierConfig{Node: "n", Skew: 5 * time.Minute, Window: 6 * time.Minute}); err == nil {
		t.Fatal("window < 2 × skew accepted")
	}
	if _, err := NewRequestVerifier(RequestVerifierConfig{Node: "bad\nnode"}); err == nil {
		t.Fatal("node name with a line break accepted")
	}
}

func TestHeaderParserStrict(t *testing.T) {
	s, _, clk, _ := setup(t)
	h, _ := SignRequest(s, "POST", "/p", "node_a", "", nil, clk.t, nil)
	if _, err := ParseRequestHeader(h); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", h + ";x=1", h + ";k=AAAA", "v=2" + h[3:], h[:len(h)-3] + "!!!"} {
		if _, err := ParseRequestHeader(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

//go:build gallery

package gui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestGallery serves the GUI with the fake backend and example data, for the screenshots of all pages (the command
// gui-gallery, nix/gallery/). It is not part of check (the build tag gallery). MAGRATHEA_GALLERY_URL is the file
// for the link; the GUI runs until SIGTERM or MAGRATHEA_GALLERY_SECONDS (default 1800).
func TestGallery(t *testing.T) {
	out := os.Getenv("MAGRATHEA_GALLERY_URL")
	if out == "" {
		t.Skip("MAGRATHEA_GALLERY_URL is not set")
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	f := galleryFake(func() time.Time { return now })
	g := gallery{fake: f, conf: &atomic.Pointer[apiv1.DeviceConfirmation]{}}
	s, err := New(g, Options{Now: func() time.Time { return now }, IdleStop: -1})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte(s.URL()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secs := 1800 * time.Second
	if v := os.Getenv("MAGRATHEA_GALLERY_SECONDS"); v != "" {
		d, err := time.ParseDuration(v + "s")
		if err != nil {
			t.Fatal(err)
		}
		secs = d
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, secs)
	defer stop()
	// The handler of Serve with the variants of the gallery (galleryHandler).
	s.mu.Lock()
	s.stopServe = cancel
	s.mu.Unlock()
	hs := &http.Server{Handler: galleryHandler(s, g), ReadHeaderTimeout: 10 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	for _, l := range ls {
		go func() { _ = hs.Serve(l) }()
	}
	<-ctx.Done()
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	_ = hs.Shutdown(sctx)
}

// galleryAccessKey is the key of the context for the state of the network access of this device in the gallery.
type galleryAccessKey struct{}

// galleryHandler is the handler of the GUI with the variants of the gallery (plan 68): the query parameter
// gallery-access selects the state of the network access of this device (info, warning, ended, noanswer, other,
// disconnect; restricted: the causes of a restriction of plan 79; LocalStatus), and gallery-login=<result> shows the notice after a login with this confirmation (confirmed,
// auth-time, no-quorum, not-necessary): the text of loginNotice, as the redirect of a login gives it.
func galleryHandler(s *Server, g gallery) http.Handler {
	h := s.Handler()
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if v := q.Get("gallery-access"); v != "" {
			r = r.WithContext(context.WithValue(r.Context(), galleryAccessKey{}, v))
		}
		if v := q.Get("gallery-login"); v != "" {
			now := g.now()
			c := &apiv1.DeviceConfirmation{Result: "failed", Reason: v, ConfirmLimitMs: 8 * 3600_000}
			switch v {
			case "confirmed":
				c = &apiv1.DeviceConfirmation{Result: v, ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli(),
					ConfirmLimitMs: 8 * 3600_000}
			case "not-necessary":
				c = &apiv1.DeviceConfirmation{Result: v, ConfirmDueMs: now.Add(7 * time.Hour).UnixMilli(),
					ConfirmLimitMs: 8 * 3600_000}
			}
			mu.Lock()
			g.conf.Store(c)
			res := s.loginNotice(r.Context())
			g.conf.Store(nil)
			mu.Unlock()
			q.Del("gallery-login")
			q.Set("notice", res.notice)
			if res.warn != "" {
				q.Set("warn", res.warn)
			}
			if res.peers > 0 {
				q.Set("peers", strconv.Itoa(res.peers))
			}
			r.URL.RawQuery = q.Encode()
		}
		h.ServeHTTP(w, r)
	})
}

// galleryFake is the fake of the tests with the example data of the gallery: an owner with a session and a step-up,
// and the optional parts of the pages. This device waits for an approval (the state notice with the verification
// code), and the network has a fingerprint (the page Invitations shows it).
func galleryFake(now func() time.Time) *fake {
	return &fake{now: now, session: true, stepUp: now().Add(time.Hour), risk: apiv1.RiskClass_RISK_CLASS_MEDIUM,
		offlineRoot: true, unmanaged: true, restricted: true, revoked: true, idleService: true, halted: true,
		status: func(st *localv1.GetStatusResponse) {
			st.DeviceState, st.VerificationCode = "pending", "4711"
			st.NetworkFingerprint = "8f3a5c1e9b2d4f6a0c7e1b3d5f7a9c2e4b6d8f0a1c3e5b7d9f2a4c6e8b0d1f3a"
		}}
}

// gallery is the fake with more and longer example data: long names, many rows, text with more lines, and reviews
// with all parts of the effects.
type gallery struct {
	*fake
	conf *atomic.Pointer[apiv1.DeviceConfirmation] // the confirmation of the login of galleryHandler (nil: none)
}

// LoginConfirmation is the confirmation of the variant gallery-login (plan 68 §4.3).
func (g gallery) LoginConfirmation() *apiv1.DeviceConfirmation {
	if g.conf == nil {
		return g.fake.LoginConfirmation()
	}
	return g.conf.Load()
}

// LocalStatus gives the state of the network access of the variant gallery-access (plan 68 §4.5): a user device with
// the confirmation limit 8 h of group:dev. now is 12:00; the warning starts 2 h before the end.
func (g gallery) LocalStatus(ctx context.Context) (*localv1.GetStatusResponse, error) {
	st, err := g.fake.LocalStatus(ctx)
	v, _ := ctx.Value(galleryAccessKey{}).(string)
	if err != nil || v == "" {
		return st, err
	}
	now := g.now()
	at := func(h, m int) int64 {
		y, mo, d := now.Date()
		return time.Date(y, mo, d, h, m, 0, 0, now.Location()).UnixMilli()
	}
	st.DeviceState, st.VerificationCode = "active", ""
	st.UserDevice, st.OwnerLogin, st.ConfirmLimitMs, st.ConfirmLayer = true, "alice", 8*3600_000, "group:dev"
	switch v {
	case "info": // before the warning: information
		st.ConfirmDueMs = at(17, 30)
	case "warning": // in the warning (2 h before the end)
		st.ConfirmDueMs = at(13, 30)
	case "ended": // after the end: the node refuses the renewal
		st.ConfirmDueMs = at(11, 30)
		st.RenewalRefused, st.RefusedReason, st.RefusedMs = "access-ended: the network access of this device ended at "+
			"11:30; its owner must log in on it", "access-ended", at(11, 40)
	case "noanswer": // after the end, and no server node answers since the end (USE-21)
		st.ConfirmDueMs, st.RenewFailedMs = at(11, 30), at(11, 35)
		st.Tunnels = nil
	case "other": // the user of the GUI is not the owner (USE-18)
		st.ConfirmDueMs, st.OwnerLogin = at(13, 30), "bob"
	case "disconnect": // the network access ended at a disconnect (connection.end_session)
		st.ConfirmDueMs, st.EndSession, st.AccessEndedMs = at(17, 30), true, at(11, 0)
		st.DisconnectedMs, st.DisconnectedBy = at(11, 0), "alice"
	case "restricted": // plan 79 §4.10: two causes of gatekeepers and a notice of the mode required
		st.Restrictions = galleryRestrictions(at)
	}
	return st, nil
}

// galleryRestrictions are the causes of a restriction and a notice for the gallery (plan 79 §4.10), with long texts.
func galleryRestrictions(at func(h, m int) int64) []*apiv1.Restriction {
	return []*apiv1.Restriction{
		{Cause: "gatekeeper", Gatekeeper: "device-management-of-the-company", SinceMs: at(9, 15), EndMs: at(23, 0),
			Reason: "disk-unencrypted", Text: "The disk of this laptop is not encrypted. Turn on the disk encryption in the " +
				"settings of the system, then wait up to one hour for the next check.",
			Help: "The service desk, phone +49 30 1234567, or the page help.example.com/disk"},
		{Cause: "missing", Gatekeeper: "edr", SinceMs: at(8, 0)},
		{Cause: "notice", Gatekeeper: "patch-level", DeadlineMs: at(12, 0) + 3*86400_000, Help: "Install the updates."},
	}
}

// Groups adds a group with an idle limit and a confirmation limit (plan 68 §5: the column Limits, "Set the limits").
func (g gallery) Groups(ctx context.Context) ([]*apiv1.Group, error) {
	gs, err := g.fake.Groups(ctx)
	if err != nil {
		return nil, err
	}
	return append(gs, &apiv1.Group{Id: "grp_contractors", Name: "contractors",
		Users: []string{"carol.with.a.long.login@example.org", "dave"}, MemberCount: 2, IdleMs: 14 * 86400_000,
		ConfirmMs: 4 * 3600_000, Description: "External staff: a short network access"}), nil
}

// Nodes gives the limits of the network in hours (plan 68 §5: Advanced, "Idle devices and network access").
func (g gallery) Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error) {
	n, err := g.fake.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	n.IdleUserMs, n.ConfirmUserMs, n.IdleServiceMs, n.ConfirmServiceMs = 30*86400_000, 12*3600_000, 90*86400_000,
		180*86400_000
	n.IdleStarted = true
	return n, nil
}

// WireGuard adds own peers of alice with the end of the network access (plan 68 §4.7): one in the future, one ended.
// The times are relative to the clock of the GUI: the page formats them with it.
func (g gallery) WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error) {
	v, err := g.fake.WireGuard(ctx)
	if err != nil {
		return nil, err
	}
	now := g.now()
	v.Peers = append(v.Peers,
		&apiv1.WireGuardPeerInfo{Id: "wgp_3", Name: "laptop-wg", Bridge: "home", OwnerLogin: "alice", State: "active",
			Ip4: "10.99.0.3", ConfirmedMs: now.Add(-3 * time.Hour).UnixMilli(), EndMs: now.Add(27 * 24 * time.Hour).UnixMilli(),
			AccessEndMs: now.Add(5 * time.Hour).UnixMilli(), SeenMs: now.Add(-10 * time.Minute).UnixMilli()},
		&apiv1.WireGuardPeerInfo{Id: "wgp_4", Name: "tablet-wg", Bridge: "home", OwnerLogin: "alice",
			State: "access-ended", Ip4: "10.99.0.4", ConfirmedMs: now.Add(-10 * time.Hour).UnixMilli(),
			EndMs: now.Add(20 * 24 * time.Hour).UnixMilli(), AccessEndMs: now.Add(-2 * time.Hour).UnixMilli()})
	return v, nil
}

// multiLine has new lines: the pages must show them as lines (not as "\n") or as one line.
const multiLine = "The exit node gw-frankfurt-01 has no tunnel to the server node n2.\nThe devices of group:travel " +
	"use gw-amsterdam-02 until the tunnel is back."

func (g gallery) effects() *apiv1.Effects {
	return &apiv1.Effects{RiskClass: g.risk,
		ReachabilityDiff: []string{
			"+ group:developers gets tcp/22 to 14 hosts (group:servers, node:n1, node:n2)",
			"+ user:alice-with-a-long-login-name@example.org gets udp/51820 to host build-runner-arm64-hetzner-falkenstein-07",
			"- group:contractors loses tcp/443 to host wiki.internal.example.org",
		},
		ChangedHosts:    []string{"laptop", "phone", "build-runner-arm64-hetzner-falkenstein-07", "n1", "n2", "n3", "nas", "printer", "tv", "router", "gw-frankfurt-01", "gw-amsterdam-02", "desktop-bob", "tablet-carol"},
		NewCertificates: []string{"laptop", "build-runner-arm64-hetzner-falkenstein-07"},
		Warnings: []string{multiLine,
			"This change gives group:developers access to 14 hosts; four-eyes: a second owner or admin must approve it."},
	}
}

// Prepare gives the effects of the gallery; the revocation of a device is critical, so that the gallery shows the
// review with the typed name (a critical change without a second approver and a step-up on the review).
func (g gallery) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error) {
	_, p, err := g.fake.Prepare(ctx, ops...)
	if err != nil {
		return nil, nil, err
	}
	e := g.effects()
	for _, o := range ops {
		if o.GetSetDeviceState().GetState() == "revoked" {
			e.RiskClass = apiv1.RiskClass_RISK_CLASS_CRITICAL
		}
		if o.GetSetNetworkIdle() != nil { // plan 68 §4.4 (question 603): the state machine refuses the change set
			return nil, nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("rejected: the users dave, "+
				"erin have no credentials (no password, no passkey, no IdP account): with a confirmation limit of 24 "+
				"hours or shorter they can not start their network access; let them set up credentials first, or give "+
				"them or their devices an own value"))
		}
		if o.GetSetIdleLimit() != nil {
			e = shortLimitEffects()
		}
	}
	return e, p, nil
}

// shortLimitEffects are the effects of a change set that gives the users of a group a short limit (plan 68 §4.4): the
// texts of internal/fsm/sessionlimit.go and idle.go.
func shortLimitEffects() *apiv1.Effects {
	return &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW,
		ChangedHosts: []string{"laptop-carol", "phone-carol", "desktop-dave", "gw-home-dave"},
		Warnings: []string{
			"group:contractors: the limits apply to the devices of 2 users: carol.with.a.long.login@example.org, dave",
			"3 devices of 2 users are over this limit: their network access ends at 2026-11-27 14:00 UTC unless the " +
				"users log in",
			"4 user devices get a confirmation limit of 24 hours or shorter: the limit is in effect for all of them " +
				"after at most 32 h (one operational lifetime)",
			"when the server nodes have no quorum, these users can not start their network access after its end; an " +
				"admin with credentials is not locked out while the server nodes have a quorum",
			"1 of these user devices never had a login of the owner on the device: gw-home-dave; give a device " +
				"without a person an own value or move it to a profile",
			"the IdP corp did not send auth_time in the last login of 1 of these users " +
				"(carol.with.a.long.login@example.org): they can not start their network access until the IdP sends it",
			"the unmanaged devices of these users have no confirmation limit: router",
			"2 devices of IdP users have exit.mode required or the kill switch: laptop-carol " +
				"(carol.with.a.long.login@example.org), phone-carol (carol.with.a.long.login@example.org); after the " +
				"end of the network access the browser on these devices can not reach the IdP: the users must log in " +
				"before the end, with magrathea login -idp <name> -device (or -web) and a browser on another device, " +
				"or with a password",
			"the WireGuard bridge home-dave on gw-home-dave stops at the end of the network access of the owner of " +
				"its device, for all its users, until the owner logs in on the device: give such a device its own " +
				"value or move it to a profile",
			"3 WireGuard peers of 2 users end with the network access of their owners, the first at 2026-11-27 " +
				"20:00 UTC: the owners must renew them at each network access (magrathea wireguard renew -all)",
		}}
}

func (g gallery) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	_, mode, create, err := g.fake.PrepareAddDevice(ctx, valid)
	return g.effects(), mode, create, err
}

func (g gallery) Hosts(ctx context.Context) ([]*apiv1.Device, error) {
	hosts, err := g.fake.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	now := g.now()
	for i, n := range []string{"build-runner-arm64-hetzner-falkenstein-07", "nas", "printer-office-2nd-floor", "tv",
		"desktop-bob", "tablet-carol", "gw-frankfurt-01", "gw-amsterdam-02"} {
		hosts = append(hosts, &apiv1.Device{Id: fmt.Sprintf("dev_g%d", i), Name: n, Owner: []string{"alice", "bob",
			"carol.with.a.long.login@example.org", "profile:prf_servers"}[i%4], State: apiv1.DeviceState_DEVICE_STATE_ACTIVE,
			Ip4: fmt.Sprintf("10.87.%d.%d", i, 20+i), Groups: []string{"developers", "servers", "travel", "printers-and-scanners"}[:1+i%4],
			OperationalNotAfterMs: now.Add(time.Duration(6+i*7) * time.Hour).UnixMilli(), LastSeenMs: now.Add(-time.Duration(i) * time.Hour).UnixMilli(),
			SeenVia: []string{"n1", "n2"}[:1+i%2], IdleReason: map[bool]string{true: multiLine}[i == 3]})
	}
	// Plan 79 §4.10: a device with the causes of two gatekeepers and a notice; its agent can not show the reason.
	hosts[len(hosts)-4].Restrictions = galleryRestrictions(func(h, m int) int64 {
		y, mo, d := now.Date()
		return time.Date(y, mo, d, h, m, 0, 0, now.Location()).UnixMilli()
	})
	hosts[len(hosts)-4].RestrictionNotShown = true
	return hosts, nil
}

func (g gallery) Users(ctx context.Context) ([]*apiv1.User, error) {
	us, err := g.fake.Users(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range us {
		if u.GetLogin() == "bob" { // plan 68 §5: the effective limits from the network
			u.EffectiveIdleMs, u.EffectiveIdleLayer, u.EffectiveConfirmMs, u.EffectiveConfirmLayer = 30*86400_000,
				"network", 12*3600_000, "network"
		}
	}
	return append(us,
		&apiv1.User{Id: "usr_carol", Login: "carol.with.a.long.login@example.org", DisplayName: "Carol Example-Longname",
			State: "active", Roles: []string{"admin", "approver", "debugger"}, Idp: "corp", IdpKey: "00u1abcdefghijklmnop",
			IdpLapse:        "the IdP did not confirm the account for 9 days\nlast login in a browser: 2026-11-18",
			EffectiveIdleMs: 14 * 86400_000, EffectiveIdleLayer: "group:contractors", EffectiveConfirmMs: 4 * 3600_000,
			EffectiveConfirmLayer: "group:contractors", ConfirmGroups: 2},
		&apiv1.User{Id: "usr_dave", Login: "dave", State: "disabled", Roles: []string{"viewer"}}), nil
}

func (g gallery) AuditEvents(ctx context.Context, since time.Time) ([]*apiv1.AuditEvent, error) {
	ev, err := g.fake.AuditEvents(ctx, since)
	if err != nil {
		return nil, err
	}
	return append(ev, &apiv1.AuditEvent{TimeMs: g.now().Add(-30 * time.Minute).UnixMilli(), Action: "change.apply",
		Actor: "carol.with.a.long.login@example.org", Target: "chg_0123456789abcdef0123456789abcdef",
		DetailsJson: `{"revision":42,"risk":"high","note":"line one\nline two","hosts":["laptop","phone","nas","printer-office-2nd-floor"]}`}), nil
}

// TestGalleryData (GUI review 0.54, group F): the example data of the gallery shows the parts that no screenshot
// showed: the fingerprint on the page Invitations, the notice of a waiting device, and a critical review with the
// typed name. Run with -tags gallery.
func TestGalleryData(t *testing.T) {
	e := &env{t: t, now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	e.f = galleryFake(func() time.Time { return e.now })
	s, err := New(gallery{fake: e.f}, Options{Now: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		t.Cleanup(func() { l.Close() })
	}
	e.s, e.h = s, s.Handler()
	u, _ := url.Parse(s.URL())
	e.host = u.Host
	e.login()
	if b := e.req("GET", "/invitations", nil, nil).Body.String(); !strings.Contains(b, "The fingerprint of the network:") {
		t.Error("the page Invitations has no fingerprint")
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b, "the verification code 4711") {
		t.Error("the device page has no notice of a waiting device")
	}
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, "Type the name <strong>laptop</strong>") {
		t.Errorf("the revocation has no typed name:\n%s", b)
	}
}

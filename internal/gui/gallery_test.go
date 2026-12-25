//go:build gallery

package gui

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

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
	s, err := New(gallery{f}, Options{Now: func() time.Time { return now }, IdleStop: -1})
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
	if err := s.Serve(ctx, ls); err != nil {
		t.Fatal(err)
	}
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
type gallery struct{ *fake }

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
	}
	return e, p, nil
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
	return hosts, nil
}

func (g gallery) Users(ctx context.Context) ([]*apiv1.User, error) {
	us, err := g.fake.Users(ctx)
	if err != nil {
		return nil, err
	}
	return append(us,
		&apiv1.User{Id: "usr_carol", Login: "carol.with.a.long.login@example.org", DisplayName: "Carol Example-Longname",
			State: "active", Roles: []string{"admin", "approver", "debugger"}, Idp: "corp", IdpKey: "00u1abcdefghijklmnop",
			IdpLapse: "the IdP did not confirm the account for 9 days\nlast login in a browser: 2026-11-18"},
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
	s, err := New(gallery{e.f}, Options{Now: func() time.Time { return e.now }})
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

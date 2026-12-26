package gui

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// WireGuard is the view of the fake: the server gives a user without a read role only the own peers and the offered
// bridges (as ListWireGuard).
func (f *fake) WireGuard(context.Context) (*apiv1.ListWireGuardResponse, error) {
	v := &apiv1.ListWireGuardResponse{
		Peers: []*apiv1.WireGuardPeerInfo{{Id: "wgp_1", Name: "phone", Bridge: "home", OwnerLogin: "alice",
			State: "active", Ip4: "10.99.0.2", EndMs: 1_800_000_000_000, AccessEndMs: f.wgAccessEndMs}},
		Offered: []*apiv1.WireGuardOffered{{Bridge: "home", Approval: "admin"}}}
	if canRead(f.roles) || f.roles == nil {
		v.Range4, v.Range6, v.MaxLifetimeMs, v.PeersPerUser = "10.99.0.0/16", "fd99::/48", 30*86_400_000, 3
		v.Bridges = []*apiv1.WireGuardBridgeInfo{{Id: "wgb_1", Name: "home", HostName: "gw", Endpoint: "vpn.example.org:51820",
			Pool4: "10.99.0.0/24", Pool6: "fd99::/64", PublicKey: "AAAA", Hosted: true, Peers: 1}}
		v.Offers = []*apiv1.WireGuardOfferInfo{{TargetKind: "group", TargetId: "grp_family", TargetName: "family",
			Bridges: []string{"home"}, Groups: "none", Approval: "admin"}}
		v.Peers = append(v.Peers, &apiv1.WireGuardPeerInfo{Id: "wgp_2", Name: "tablet", Bridge: "home",
			OwnerLogin: "bob", State: "pending"})
	}
	return v, nil
}

func (f *fake) WireGuardPeerFile(_ context.Context, id string, private []byte) (string, error) {
	if id != "wgp_1" && id != "wgp_new" {
		return "", errors.New("no peer")
	}
	key := "# PrivateKey = <the private key of this peer>\n"
	if private != nil {
		key = "PrivateKey = PRIVATEKEY\n"
	}
	return "[Interface]\n" + key + "Address = 10.99.0.2/32\n\n[Peer]\nPublicKey = AAAA\n", nil
}

func (f *fake) AddWireGuardPeerOp(_ context.Context, s admin.WireGuardPeerSpec) (*raftv1.AddWireGuardPeer, []byte, error) {
	if s.Bridge != "home" {
		return nil, nil, errors.New("no WireGuard bridge " + s.Bridge)
	}
	op := &raftv1.AddWireGuardPeer{Id: "wgp_new", Name: s.Name, BridgeId: "wgb_1", OwnerUserId: "usr_alice",
		PublicKey: s.PublicKey}
	if s.PublicKey == "" {
		op.PublicKey, op.KeyByFrontend = "PUB", true
		return op, []byte("private"), nil
	}
	return op, nil, nil
}

// TestWireGuardPage (plan 58 step e): a user without a read role sees the own peers and the offered bridges, no admin
// section; the configuration page has the file without the private key and the QR code; the add flow shows the file
// with the private key and its QR code after the apply.
func TestWireGuardPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.roles = true, []string{}
	body := e.req("GET", "/wireguard", nil, nil).Body.String()
	for _, want := range []string{"Your peers", "phone", "10.99.0.2", "You can add peers on these bridges: home (a new peer waits",
		"/wireguard/peers/wgp_1/config", "/wireguard/peers/wgp_1/renew", "/wireguard/peers/wgp_1/rekey",
		"/wireguard/peers/wgp_1/revoke", `href="/wireguard"`, "Add a peer"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of a user has no %q", want)
		}
	}
	for _, bad := range []string{"The bridges (admin)", "tablet", "/wireguard/gate", `href="/users"`} {
		if strings.Contains(body, bad) {
			t.Errorf("the page of a user has %q", bad)
		}
	}
	cfg := e.req("GET", "/wireguard/peers/wgp_1/config", nil, nil).Body.String()
	if !strings.Contains(cfg, "# PrivateKey = &lt;the private key") || strings.Contains(cfg, "\nPrivateKey =") ||
		!strings.Contains(cfg, "<svg") || !strings.Contains(cfg, "/wireguard/peers/wgp_1/download") {
		t.Errorf("the configuration page:\n%s", cfg)
	}
	if w := e.req("GET", "/wireguard/peers/wgp_1/download", nil, nil); !strings.Contains(w.Header().Get("Content-Disposition"),
		"phone.conf") || strings.Contains(w.Body.String(), "\nPrivateKey =") {
		t.Errorf("the download: %v %s", w.Header(), w.Body)
	}
	if w := e.req("GET", "/wireguard/peers/wgp_9/config", nil, nil); w.Code != 404 {
		t.Errorf("an unknown peer: %d", w.Code)
	}
	// Add: the review, then the file with the private key and the QR code.
	w := e.req("POST", "/wireguard/peers", url.Values{"name": {"laptop"}, "bridge": {"home"}}, nil)
	loc := w.Header().Get("Location")
	e.apply(w)
	if op := e.f.lastOp().GetAddWireGuardPeer(); op.GetName() != "laptop" || !op.GetKeyByFrontend() {
		t.Fatalf("add: %v", e.f.lastOp())
	}
	done := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(done, "laptop.conf") || !strings.Contains(done, "PrivateKey = PRIVATEKEY") ||
		!strings.Contains(done, "<svg") || !strings.Contains(done, "only once") {
		t.Errorf("the result of add:\n%s", done)
	}
	e.apply(e.req("POST", "/wireguard/peers/wgp_1/renew", url.Values{}, nil))
	if e.f.lastOp().GetRenewWireGuardPeer().GetId() != "wgp_1" {
		t.Errorf("renew: %v", e.f.lastOp())
	}
	// "Renew all my peers" (plan 68 §4.7, question 604): one change set with the renewals of the own peers.
	if !strings.Contains(body, "/wireguard/renew-all") || !strings.Contains(body, "Renew all my peers") {
		t.Error("the page of a user has no action Renew all my peers")
	}
	e.apply(e.req("POST", "/wireguard/renew-all", url.Values{}, nil))
	if e.f.lastOp().GetRenewWireGuardPeer().GetId() != "wgp_1" {
		t.Errorf("renew all: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/wireguard/peers/wgp_1/rekey", url.Values{"public_key": {"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}}, nil))
	if op := e.f.lastOp().GetRekeyWireGuardPeer(); op.GetId() != "wgp_1" || op.GetKeyByFrontend() {
		t.Errorf("rekey with a key of the client: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/wireguard/peers/wgp_1/revoke", url.Values{}, nil))
	if e.f.lastOp().GetRevokeWireGuardPeer().GetId() != "wgp_1" {
		t.Errorf("revoke: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/wireguard/peers", url.Values{"name": {"x"}}, nil); !strings.Contains(w.Header().Get("Location"),
		"nothing+changed") {
		t.Errorf("a peer without a bridge: %s", w.Header().Get("Location"))
	}
}

// TestWireGuardAdmin (plan 58 step e): a reader sees all peers and the admin section; the forms make the operations of
// magrathea admin wireguard.
func TestWireGuardAdmin(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/wireguard", nil, nil).Body.String()
	for _, want := range []string{"The peers", "tablet", "/wireguard/peers/wgp_2/approve", "The bridges (admin)",
		`value="10.99.0.0/16"`, `name="days" value="30"`, "vpn.example.org:51820", "/wireguard/bridges/wgb_1/rekey",
		"group family: bridges home, groups none, approval admin", `<datalist id="hosts">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of an admin has no %q", want)
		}
	}
	for _, c := range []struct {
		path string
		form url.Values
		ok   func(*raftv1.Operation) bool
	}{
		{"/wireguard/ranges", url.Values{"range4": {"10.98.0.0/16"}, "range6": {"fd98::/48"}},
			func(o *raftv1.Operation) bool { return o.GetSetWireGuardRanges().GetCidr6() == "fd98::/48" }},
		{"/wireguard/gate", url.Values{"days": {"0"}, "per_user": {"5"}},
			func(o *raftv1.Operation) bool {
				g := o.GetSetWireGuardGate()
				return g != nil && g.GetMaxLifetimeMs() == 0 && g.GetPeersPerUser() == 5
			}},
		{"/wireguard/bridges", url.Values{"name": {"home"}, "host": {"laptop"}, "endpoint": {"h:1"}, "dns_forward": {"on"}},
			func(o *raftv1.Operation) bool {
				b := o.GetPutWireGuardBridge()
				return b.GetId() == "wgb_1" && b.GetDnsForward() && b.GetDeviceId() != ""
			}},
		{"/wireguard/bridges/wgb_1/rekey", url.Values{},
			func(o *raftv1.Operation) bool { return o.GetRekeyWireGuardBridge().GetId() == "wgb_1" }},
		{"/wireguard/bridges/wgb_1/remove", url.Values{},
			func(o *raftv1.Operation) bool { return o.GetDeleteWireGuardBridge().GetId() == "wgb_1" }},
		{"/wireguard/offers", url.Values{"kind": {"group"}, "target": {"family"}, "bridges": {"home"}, "approval": {"none"}},
			func(o *raftv1.Operation) bool {
				f := o.GetSetWireGuardOffer()
				return f.GetTargetId() == "grp_family" && f.GetApproval() == "none" && f.GetGroups() == "none" &&
					len(f.GetBridgeIds()) == 1
			}},
		{"/wireguard/offers", url.Values{"kind": {"group"}, "target": {"family"}, "clear": {"on"}},
			func(o *raftv1.Operation) bool { return o.GetSetWireGuardOffer().GetClear() }},
		{"/wireguard/peers/wgp_2/approve", url.Values{},
			func(o *raftv1.Operation) bool { return o.GetApproveWireGuardPeer().GetId() == "wgp_2" }},
	} {
		e.apply(e.req("POST", c.path, c.form, nil))
		if !c.ok(e.f.lastOp()) {
			t.Errorf("%s %v: %v", c.path, c.form, e.f.lastOp())
		}
	}
	// S-412: the local revocation of a peer needs its name typed again.
	if !strings.Contains(body, "/wireguard/peers/wgp_1/revoke-local") {
		t.Error("the page of an admin has no local revocation of a peer")
	}
	if w := e.req("POST", "/wireguard/peers/wgp_1/revoke-local", url.Values{"confirm": {"tablet"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "nothing+changed") || e.f.called("revoke-peer-local") {
		t.Errorf("a local revocation with another name: %s", w.Header().Get("Location"))
	}
	if w := e.req("POST", "/wireguard/peers/wgp_1/revoke-local", url.Values{"confirm": {"phone"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "revoked+on+this+node") || !e.f.called("revoke-peer-local wgp_1") {
		t.Errorf("the local revocation of a peer: %s", w.Header().Get("Location"))
	}
	for _, bad := range []struct {
		path string
		form url.Values
	}{{"/wireguard/ranges", url.Values{"range4": {"10.98.0.0/16"}}}, {"/wireguard/gate", url.Values{"days": {"91"}, "per_user": {"3"}}},
		{"/wireguard/bridges", url.Values{"name": {"x"}, "host": {"nope"}, "endpoint": {"h:1"}}},
		{"/wireguard/offers", url.Values{"kind": {"group"}, "target": {"family"}, "bridges": {"nope"}}}} {
		if w := e.req("POST", bad.path, bad.form, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("%s %v: %s", bad.path, bad.form, w.Header().Get("Location"))
		}
	}
}

// TestWireGuardPolishGUI (the gallery review L2, L3, L4): the states of the peers are badges as on the page Devices,
// the page uses the time of the GUI, and the review of "Renew all my peers" names the peers.
func TestWireGuardPolishGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.wgAccessEndMs = e.now.Add(2 * time.Hour).UnixMilli()
	body := e.req("GET", "/wireguard", nil, nil).Body.String()
	at := e.now.Add(2 * time.Hour).Local().Format("15:04")
	if !strings.Contains(body, `<span class="badge b-ok">active</span> <span class="state-note">network access until `+at) {
		t.Error("the state of the peer phone is not a badge with the time of the GUI")
	}
	w := e.req("POST", "/wireguard/renew-all", url.Values{}, nil)
	if review := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(review,
		"The peers: phone.") {
		t.Error("the review of Renew all my peers does not name the peers")
	}
}

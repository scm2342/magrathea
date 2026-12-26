package gui

// The page WireGuard (release 0.50, plan 58 step e): the WireGuard peers of the user (a reader sees all peers), their
// configuration as a wg-quick file and a QR code, and for the readers the ranges, the gate, the bridges and the
// offers (as magrathea wireguard and magrathea admin wireguard). Each change shows the review first.

import (
	"context"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

const wireguardBack = "/wireguard"

func (s *Server) wireguardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /wireguard", s.wireguardPage)
	mux.HandleFunc("POST /wireguard/peers", s.wireguardPeerAdd)
	mux.HandleFunc("GET /wireguard/peers/{id}/config", s.wireguardConfig)
	mux.HandleFunc("GET /wireguard/peers/{id}/download", s.wireguardDownload)
	mux.HandleFunc("POST /wireguard/peers/{id}/{action}", s.wireguardPeerAction)
	mux.HandleFunc("POST /wireguard/renew-all", s.wireguardRenewAll)
	mux.HandleFunc("POST /wireguard/ranges", s.wireguardRanges)
	mux.HandleFunc("POST /wireguard/gate", s.wireguardGate)
	mux.HandleFunc("POST /wireguard/bridges", s.wireguardBridgePut)
	mux.HandleFunc("POST /wireguard/bridges/{id}/{action}", s.wireguardBridgeAction)
	mux.HandleFunc("POST /wireguard/offers", s.wireguardOffer)
}

// wireguardView is the page WireGuard.
type wireguardView struct {
	Admin    bool // the user can read the network: the admin section
	Peers    []wgPeerRow
	RenewAll bool     // the user has own peers that a renewal extends: the action "Renew all my peers"
	Bridges  []string // the bridges of the form "Add a peer"
	Offered  []string // the offered bridges of the user (with the approval)
	Ranges   [2]string
	GateDays int64
	PerUser  uint32
	Rows     []wgBridgeRow
	Offers   []*apiv1.WireGuardOfferInfo
	Hosts    []string
	Users    []string
	Profiles []string
	Groups   []string
	Config   *wgConfigView // the configuration of one peer
}

type wgPeerRow struct {
	ID, Name, Bridge, Address, Owner, State string
	Pending, Ended                          bool
	Word, Note, Class                       string // the state as a badge and its note (the gallery review L2)
}

// wgPeerBadge is the state of a peer as a badge: the word, the note (the rest of the text of the state) and the class.
func wgPeerBadge(p *apiv1.WireGuardPeerInfo, text string) (word, note, class string) {
	word = p.GetState()
	switch word {
	case "active":
		class = "b-ok"
	case "pending", "idle":
		class = "b-warn"
	case "access-ended":
		word, class = "access ended", "b-err"
		text = strings.TrimPrefix(text, "network access ended ")
	default:
		class = "b-dim"
	}
	note = strings.TrimPrefix(strings.TrimPrefix(text, p.GetState()), ",")
	return word, strings.TrimSpace(note), class
}

type wgBridgeRow struct {
	ID, Name, Host, Endpoint, Pools, State string
	DNSForward                             bool
	Peers                                  uint32
	Key                                    string // the public WireGuard key: the users compare it (S-410)
}

type wgConfigView struct {
	ID, Name, File string
	QR             template.HTML
}

// wireguardData reads the view of the user (the server gives a user without a read role only the own peers and the
// offered bridges).
func (s *Server) wireguardData(r *http.Request, d *pageData) *wireguardView {
	p := &wireguardView{Admin: canRead(d.Who.GetRoles())}
	err := s.do(r, func(ctx context.Context) error {
		v, err := s.b.WireGuard(ctx)
		if err != nil {
			return err
		}
		for _, x := range v.GetPeers() {
			owner := x.GetOwnerLogin()
			if owner == "" {
				owner = "profile " + x.GetOwnerProfile()
			}
			state := admin.WireGuardPeerStateAt(x, s.o.Now().Local()) // L3: the time of the GUI
			row := wgPeerRow{ID: x.GetId(), Name: x.GetName(), Bridge: x.GetBridge(), Address: dash(x.GetIp4()),
				Owner: owner, State: state, Pending: x.GetState() == "pending", Ended: x.GetState() == "ended"}
			row.Word, row.Note, row.Class = wgPeerBadge(x, state)
			p.Peers = append(p.Peers, row)
		}
		_, err = admin.RenewAllWireGuardPeers(v, d.Who.GetLogin())
		p.RenewAll = err == nil
		for _, o := range v.GetOffered() {
			p.Bridges = append(p.Bridges, o.GetBridge())
			note := o.GetBridge()
			if o.GetApproval() == "admin" {
				note += " (a new peer waits for an approver)"
			}
			p.Offered = append(p.Offered, note)
		}
		if !p.Admin {
			return nil
		}
		p.Bridges = nil
		p.Ranges = [2]string{v.GetRange4(), v.GetRange6()}
		p.GateDays = v.GetMaxLifetimeMs() / int64(24*time.Hour/time.Millisecond)
		p.PerUser = v.GetPeersPerUser()
		for _, b := range v.GetBridges() {
			p.Bridges = append(p.Bridges, b.GetName())
			host := "device " + b.GetHostName()
			if b.GetServerNode() {
				host = "server node " + b.GetHostName()
			}
			state := admin.WireGuardBridgeState(b) // S-430: with the state that the host reports
			p.Rows = append(p.Rows, wgBridgeRow{ID: b.GetId(), Name: b.GetName(), Host: host, Endpoint: b.GetEndpoint(),
				Pools: b.GetPool4() + ", " + b.GetPool6(), State: state, DNSForward: b.GetDnsForward(), Peers: b.GetPeers(),
				Key: b.GetPublicKey()})
		}
		p.Offers = v.GetOffers()
		hosts, err := s.b.Hosts(ctx)
		if err != nil {
			return err
		}
		p.Hosts = hostNames(hosts)
		users, err := s.b.Users(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			p.Users = append(p.Users, u.GetLogin())
		}
		profiles, err := s.b.Profiles(ctx)
		if err != nil {
			return err
		}
		for _, x := range profiles {
			p.Profiles = append(p.Profiles, x.GetName())
		}
		groups, err := s.b.Groups(ctx)
		if err != nil {
			return err
		}
		for _, g := range groups {
			p.Groups = append(p.Groups, g.GetName())
		}
		return nil
	})
	if err != nil {
		d.Error = joinErr(d.Error, errText(err))
	}
	return p
}

func (s *Server) wireguardPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "wireguard", "WireGuard")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/wireguard", http.StatusSeeOther)
		return
	}
	d.Page = s.wireguardData(r, d)
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "wireguard", d, http.StatusOK)
}

// wireguardPeer finds a peer of the view by its ID.
func (s *Server) wireguardPeer(r *http.Request, id string) (*apiv1.WireGuardPeerInfo, error) {
	var peer *apiv1.WireGuardPeerInfo
	err := s.do(r, func(ctx context.Context) error {
		v, err := s.b.WireGuard(ctx)
		for _, p := range v.GetPeers() {
			if p.GetId() == id {
				peer = p
			}
		}
		return err
	})
	return peer, err
}

// wireguardConfig shows the configuration of a peer (without the private key) as text and as a QR code.
func (s *Server) wireguardConfig(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "wireguard", "WireGuard configuration")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/wireguard", http.StatusSeeOther)
		return
	}
	id := r.PathValue("id")
	peer, err := s.wireguardPeer(r, id)
	if err == nil && peer == nil {
		http.NotFound(w, r)
		return
	}
	var file string
	if err == nil {
		err = s.do(r, func(ctx context.Context) (err error) { file, err = s.b.WireGuardPeerFile(ctx, id, nil); return err })
	}
	if err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	qr, err := qrSVG(file)
	if err != nil {
		d.Error = addErr(d.Error, "QR code", err)
	}
	d.Title = "The configuration of " + peer.GetName()
	d.Page = &wireguardView{Config: &wgConfigView{ID: id, Name: peer.GetName(), File: file, QR: qr}}
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "wireguard", d, http.StatusOK)
}

// wireguardDownload sends the configuration of a peer (without the private key) as <name>.conf.
func (s *Server) wireguardDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer, err := s.wireguardPeer(r, id)
	if err == nil && peer == nil {
		http.NotFound(w, r)
		return
	}
	var file string
	if err == nil {
		err = s.do(r, func(ctx context.Context) (err error) { file, err = s.b.WireGuardPeerFile(ctx, id, nil); return err })
	}
	if err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	s.attachment(w, r, "/wireguard/peers/"+id+"/config", peer.GetName()+".conf", []byte(file))
}

// wireguardChange is change for a new peer or a new key: after the apply, the result has the configuration file (with
// the private key when this frontend made it) and its QR code.
func (s *Server) wireguardChange(w http.ResponseWriter, r *http.Request, verb, title, note, peerID, name string, private []byte,
	ops ...*raftv1.Operation) {
	var effects *apiv1.Effects
	var p Pending
	var who *apiv1.WhoAmIResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		effects, p, err = s.b.Prepare(ctx, ops...)
		return err
	})
	if err != nil {
		fail(w, r, wireguardBack, title+": "+errText(err))
		return
	}
	rv := s.changeReview(&review{title: title, verb: verb, note: note, back: wireguardBack, effects: effects}, title, p, who)
	run := rv.run
	rv.run = func(ctx context.Context) (result, error) {
		res, err := run(ctx)
		if err != nil || strings.Contains(res.notice, "proposed as") {
			if err == nil && private != nil {
				res.notice += " The private key of this page is lost: after the approval, make a new key (Rekey)."
			}
			return res, err
		}
		file, ferr := s.b.WireGuardPeerFile(ctx, peerID, private)
		if ferr != nil {
			res.notice += " The configuration: " + errText(ferr)
			if private != nil {
				res.notice += " The private key of this page is lost: make a new key (Rekey) later."
			}
			return res, nil
		}
		res.notice += " Scan the QR code with the WireGuard app, or download the file."
		if private != nil {
			res.notice += " The file has the private key: this page shows it only once."
		}
		res.files = []resultFile{{Name: name + ".conf", Text: file}}
		return res, nil
	}
	id := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// wireguardPeerAdd adds a peer (as magrathea wireguard add).
func (s *Server) wireguardPeerAdd(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	spec := admin.WireGuardPeerSpec{Name: f("name"), Bridge: f("bridge"), User: f("user"), Profile: f("profile"),
		PublicKey: f("public_key")}
	if spec.Name == "" || spec.Bridge == "" {
		fail(w, r, wireguardBack, "A peer needs a name and a bridge; nothing changed.")
		return
	}
	var op *raftv1.AddWireGuardPeer
	var private []byte
	if err := s.do(r, func(ctx context.Context) (err error) {
		op, private, err = s.b.AddWireGuardPeerOp(ctx, spec)
		return err
	}); err != nil {
		fail(w, r, wireguardBack, errText(err)+"; nothing changed.")
		return
	}
	note := "A device without an agent gets access to the network through the bridge (high: a step-up)."
	if private != nil {
		note += " This page makes the key pair; the result shows the private key once."
	}
	s.wireguardChange(w, r, "Add", "Add the WireGuard peer "+spec.Name, note, op.GetId(), spec.Name, private, admin.Op(op))
}

// wireguardPeerAction renews, rekeys, revokes or approves a peer.
func (s *Server) wireguardPeerAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	peer, err := s.wireguardPeer(r, id)
	if err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	if peer == nil {
		http.NotFound(w, r)
		return
	}
	name := peer.GetName()
	switch action {
	case "renew":
		s.change(w, r, wireguardBack, "Renew", "Renew the WireGuard peer "+name, "The peer lives to the maximum lifetime "+
			"of the gate again.", admin.Op(&raftv1.RenewWireGuardPeer{Id: id}))
	case "revoke":
		s.change(w, r, wireguardBack, "Revoke", "Revoke the WireGuard peer "+name, "The peer stops at once. Its key and its "+
			"addresses are not used again.", admin.Op(&raftv1.RevokeWireGuardPeer{Id: id}))
	case "revoke-local": // S-412: wireguard revoke -local, not a change set; the name typed again
		if strings.TrimSpace(r.PostFormValue("confirm")) != name {
			fail(w, r, wireguardBack, "Revoke on this node: type the name of the peer ("+name+"); nothing changed.")
			return
		}
		if err := s.do(r, func(ctx context.Context) error {
			_, err := s.b.RevokeWireGuardPeerLocal(ctx, id)
			return err
		}); err != nil {
			fail(w, r, wireguardBack, withHint("Revoke on this node: "+errText(err), " (it needs a step-up: the page "+
				"Account)"))
			return
		}
		redirect(w, r, wireguardBack, name+": revoked on this node; its bridges leave it out. When the cluster has "+
			"quorum again, revoke the peer (Revoke …).")
	case "approve":
		s.change(w, r, wireguardBack, "Approve", "Approve the WireGuard peer "+name, "", admin.Op(&raftv1.ApproveWireGuardPeer{Id: id}))
	case "rekey":
		op, private, err := admin.RekeyWireGuardPeerOp(id, strings.TrimSpace(r.PostFormValue("public_key")))
		if err != nil {
			fail(w, r, wireguardBack, errText(err)+"; nothing changed.")
			return
		}
		s.wireguardChange(w, r, "Renew key", "A new key for the WireGuard peer "+name, "The old key stops at once.", id, name,
			private, admin.Op(op))
	default:
		http.NotFound(w, r)
	}
}

// wireguardRenewAll renews all own peers in one change set: one step-up (plan 68 §4.7, question 604).
func (s *Server) wireguardRenewAll(w http.ResponseWriter, r *http.Request) {
	var ops []*raftv1.Operation
	var names []string
	if err := s.do(r, func(ctx context.Context) error {
		v, err := s.b.WireGuard(ctx)
		if err != nil {
			return err
		}
		who, err := s.b.WhoAmI(ctx)
		if err != nil {
			return err
		}
		ops, err = admin.RenewAllWireGuardPeers(v, who.GetLogin())
		for _, op := range ops { // L4: the review names the peers
			for _, p := range v.GetPeers() {
				if p.GetId() == op.GetRenewWireGuardPeer().GetId() {
					names = append(names, p.GetName())
				}
			}
		}
		return err
	}); err != nil {
		fail(w, r, wireguardBack, errText(err)+"; nothing changed.")
		return
	}
	s.change(w, r, wireguardBack, "Renew", "Renew all my WireGuard peers", "The peers: "+strings.Join(names, ", ")+
		". Each peer lives to the maximum lifetime of the gate again, and a new network access of each peer starts. "+
		"One step-up for all peers.", ops...)
}

// wireguardRanges sets the WireGuard ranges (both or none).
func (s *Server) wireguardRanges(w http.ResponseWriter, r *http.Request) {
	r4, r6 := strings.TrimSpace(r.PostFormValue("range4")), strings.TrimSpace(r.PostFormValue("range6"))
	if (r4 == "") != (r6 == "") {
		fail(w, r, wireguardBack, "Give both ranges (IPv4 and IPv6) or none; nothing changed.")
		return
	}
	s.change(w, r, wireguardBack, "Apply", "Set the WireGuard ranges", "The ranges change only while the gate is off and no "+
		"bridge has a pool.", admin.Op(&raftv1.SetWireGuardRanges{Cidr4: r4, Cidr6: r6}))
}

// wireguardGate sets the gate: the maximum lifetime in days (0: off) and the quota of a user.
func (s *Server) wireguardGate(w http.ResponseWriter, r *http.Request) {
	days, err1 := strconv.Atoi(strings.TrimSpace(r.PostFormValue("days")))
	per, err2 := strconv.Atoi(strings.TrimSpace(r.PostFormValue("per_user")))
	if err1 != nil || err2 != nil || days < 0 || days > 90 || per < 0 || per > 100 {
		fail(w, r, wireguardBack, "The gate needs 0 to 90 days and 0 to 100 peers for each user; nothing changed.")
		return
	}
	title := "Turn the WireGuard gate on"
	if days == 0 {
		title = "Turn the WireGuard gate off"
	}
	s.change(w, r, wireguardBack, turn(days > 0), title, "Off: all peers stop until the gate is on again.",
		admin.Op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(days) * int64(24*time.Hour/time.Millisecond),
			PeersPerUser: int32(per)}))
}

// wireguardBridgePut adds or changes a bridge (as magrathea admin wireguard bridge put).
func (s *Server) wireguardBridgePut(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	name, host, endpoint := f("name"), f("host"), f("endpoint")
	if name == "" || host == "" || endpoint == "" {
		fail(w, r, wireguardBack, "A bridge needs a name, a device or server node, and an endpoint; nothing changed.")
		return
	}
	var v *apiv1.ListWireGuardResponse
	var hosts []*apiv1.Device
	err := s.do(r, func(ctx context.Context) (err error) {
		if v, err = s.b.WireGuard(ctx); err != nil {
			return err
		}
		hosts, err = s.b.Hosts(ctx)
		return err
	})
	if err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	device, node, ok := hostRef(hosts, host)
	if !ok {
		fail(w, r, wireguardBack, "No device or server node "+host+"; nothing changed.")
		return
	}
	op := &raftv1.PutWireGuardBridge{Name: name, DeviceId: device, NodeId: node, Endpoint: endpoint,
		DnsForward: r.PostFormValue("dns_forward") != ""}
	verb, title := "Add", "Add the WireGuard bridge "+name
	if b := admin.WireGuardBridgeByName(v, name); b != nil {
		op.Id, verb, title = b.GetId(), "Apply", "Change the WireGuard bridge "+name
	} else if op.Id, err = s.b.NewID(ids.WireGuardBridge); err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	s.change(w, r, wireguardBack, verb, title, "The host decrypts the traffic of the peers (critical).", admin.Op(op))
}

// wireguardBridgeAction removes a bridge or asks its host for new keys.
func (s *Server) wireguardBridgeAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	var v *apiv1.ListWireGuardResponse
	if err := s.do(r, func(ctx context.Context) (err error) { v, err = s.b.WireGuard(ctx); return err }); err != nil {
		fail(w, r, wireguardBack, errText(err))
		return
	}
	var b *apiv1.WireGuardBridgeInfo
	for _, x := range v.GetBridges() {
		if x.GetId() == id {
			b = x
		}
	}
	if b == nil {
		http.NotFound(w, r)
		return
	}
	switch action {
	case "remove":
		s.change(w, r, wireguardBack, "Remove", "Remove the WireGuard bridge "+b.GetName(), "Its peers stop.",
			admin.Op(&raftv1.DeleteWireGuardBridge{Id: id}))
	case "rekey":
		s.change(w, r, wireguardBack, "Renew keys", "New keys for the WireGuard bridge "+b.GetName(), "The host makes new keys. "+
			"Then each peer needs its configuration again.", admin.Op(&raftv1.RekeyWireGuardBridge{Id: id}))
	default:
		http.NotFound(w, r)
	}
}

// wireguardOffer sets or clears the offer of a profile or a group.
func (s *Server) wireguardOffer(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	kind, target, clear := f("kind"), f("target"), r.PostFormValue("clear") != ""
	if (kind != "profile" && kind != "group") || target == "" || (!clear && f("bridges") == "") {
		fail(w, r, wireguardBack, "An offer needs a profile or a group and at least one bridge; nothing changed.")
		return
	}
	op := &raftv1.SetWireGuardOffer{TargetKind: kind, Clear: clear}
	err := s.do(r, func(ctx context.Context) error {
		v, err := s.b.WireGuard(ctx)
		if err != nil {
			return err
		}
		if !clear {
			op.Groups, op.Approval = or(f("groups"), "none"), or(f("approval"), "admin")
			for _, n := range fields(f("bridges")) {
				b := admin.WireGuardBridgeByName(v, n)
				if b == nil {
					return errNotFound("WireGuard bridge " + n)
				}
				op.BridgeIds = append(op.BridgeIds, b.GetId())
			}
		}
		for _, o := range v.GetOffers() {
			if o.GetTargetKind() == kind && o.GetTargetName() == target {
				op.TargetId = o.GetTargetId()
			}
		}
		if op.TargetId != "" {
			return nil
		}
		if kind == "group" {
			groups, err := s.b.Groups(ctx)
			for _, g := range groups {
				if g.GetName() == target {
					op.TargetId = g.GetId()
				}
			}
			if err != nil {
				return err
			}
		} else {
			profiles, err := s.b.Profiles(ctx)
			for _, p := range profiles {
				if p.GetName() == target {
					op.TargetId = p.GetId()
				}
			}
			if err != nil {
				return err
			}
		}
		if op.TargetId == "" {
			return errNotFound(kind + " " + target)
		}
		return nil
	})
	if err != nil {
		fail(w, r, wireguardBack, errText(err)+"; nothing changed.")
		return
	}
	verb, title, note := "Apply", "Set the WireGuard offer of the "+kind+" "+target, "Its users add own peers on these bridges (high; "+
		"critical with the groups of the owner or without an approval)."
	if clear {
		verb, title, note = "Remove", "Remove the WireGuard offer of the "+kind+" "+target, "The peers of the offer stop."
	}
	s.change(w, r, wireguardBack, verb, title, note, admin.Op(op))
}

// errNotFound is the error of an unknown name of a form.
type errNotFound string

func (e errNotFound) Error() string { return "no " + string(e) }

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

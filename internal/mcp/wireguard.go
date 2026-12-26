package mcp

// The tools of the WireGuard bridges (release 0.50, plan 58 step e): the reads list_wireguard (admin wireguard list,
// wireguard list) and get_wireguard_config (wireguard config: the file without a private key), and the proposals of
// the ranges, the gate, the bridges, the offers and the peers. A peer only with the public key of the client: the
// guard rail refuses a key pair of the frontend (an AI tool never sees a private key, plan 58 §9).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

// backendWireGuard are the functions of the Backend for the WireGuard bridges (admin.Client has them).
type backendWireGuard interface {
	WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error)
	WireGuardPeerFile(ctx context.Context, peerID string, private []byte) (string, error)
	AddWireGuardPeerOp(ctx context.Context, s admin.WireGuardPeerSpec) (*raftv1.AddWireGuardPeer, []byte, error)
}

// addWireGuard adds the tools of the WireGuard bridges.
func addWireGuard(s *mcp.Server, t *tools) {
	addRead(s, "list_wireguard", "The WireGuard bridges: the ranges, the gate (the maximum lifetime of a"+
		" peer, the quota of a user), the bridges with their hosts, endpoints and pools, the offers, the peers with"+
		" their owners, states, ends, idle times, last handshakes and outdated configurations, and the bridges on"+
		" which the user can add own peers. A user without a read role sees only the own peers."+untrusted,
		t.listWireGuard)
	addRead(s, "get_wireguard_config", "The wg-quick file of a WireGuard peer, without the private key (the client"+
		" adds its own key). The owner or a reader.", t.wireGuardConfig)
	addPropose(s, t, "propose_wireguard_range", "Propose the WireGuard ranges of the network (an IPv4 and an IPv6"+
		" range outside the overlay and the routes, or none). Only while the gate is off and no bridge has a pool."+
		" Risk critical."+proposeNote, false, t.proposeWireGuardRange)
	addPropose(s, t, "propose_wireguard_gate", "Propose the WireGuard gate: the maximum lifetime of a peer after its"+
		" last renewal (1 to 90 days; 0: off, all peers stop) and the quota of a user. On: risk critical."+proposeNote,
		false, t.proposeWireGuardGate)
	addPropose(s, t, "propose_wireguard_bridge_put", "Propose a new WireGuard bridge, or a change of one: its host"+
		" (a device or a server node; it does not change), its endpoint host:port, and the DNS forward. Risk"+
		" critical."+proposeNote, false, t.proposeWireGuardBridgePut)
	addPropose(s, t, "propose_wireguard_bridge_remove", "Propose the removal of a WireGuard bridge: its peers stop."+
		" Risk critical."+proposeNote, true, t.proposeWireGuardBridgeRemove)
	addPropose(s, t, "propose_wireguard_bridge_rekey", "Propose new keys of a WireGuard bridge: the host makes them;"+
		" each peer needs its configuration again. Risk high."+proposeNote, false, t.proposeWireGuardBridgeRekey)
	addPropose(s, t, "propose_wireguard_offer", "Propose the WireGuard offer of a profile or a group (the bridges on"+
		" which its users add own peers; groups none or inherit; approval admin or none), or its removal. Risk high;"+
		" critical with inherit or without an approval."+proposeNote, false, t.proposeWireGuardOffer)
	addPropose(s, t, "propose_wireguard_peer_add", "Propose a new WireGuard peer with the public key of the client"+
		" (wg pubkey; never a private key). Without owner: the user of the session; an admin can give a user or a"+
		" profile. Risk high."+proposeNote, false, t.proposeWireGuardPeerAdd)
	addPropose(s, t, "propose_wireguard_peer", "Propose an action on a WireGuard peer: renew (to the maximum"+
		" lifetime; it also starts a new network access of the peer), renew_all (all own peers in one change set:"+
		" one step-up; no peer), rekey (a new public key of the client), revoke (end it) or approve (a peer that waits). Risk"+
		" high; revoke low."+proposeNote, false, t.proposeWireGuardPeer)
}

// WireGuardList is the result of list_wireguard.
type WireGuardList struct {
	Range4       string             `json:"range4,omitempty"`
	Range6       string             `json:"range6,omitempty"`
	MaxLifetime  string             `json:"max_lifetime"` // "off" or a number of days
	PeersPerUser uint32             `json:"peers_per_user"`
	Bridges      []WireGuardBridge  `json:"bridges"`
	Offers       []WireGuardOffer   `json:"offers"`
	Peers        []WireGuardPeer    `json:"peers"`
	Offered      []WireGuardOffered `json:"offered"`
}

// WireGuardBridge is a bridge of list_wireguard.
type WireGuardBridge struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	ServerNode bool   `json:"server_node"`
	HostState  string `json:"host_state"`
	Hosted     bool   `json:"hosted"` // the host reports the capability wireguard-bridge
	Endpoint   string `json:"endpoint"`
	Pool4      string `json:"pool4"`
	Pool6      string `json:"pool6"`
	PublicKey  string `json:"public_key,omitempty"`
	KeysAt     string `json:"keys_at,omitempty"`
	RekeyAsked string `json:"rekey_asked,omitempty"`
	DNSForward bool   `json:"dns_forward"`
	Peers      uint32 `json:"active_peers"`
	// S-430: the state that the host of the bridge reports (runs, starts, fails, stopped, unknown; empty: not reported,
	// for example a bridge on a server node), why it does not run, the time of the report, the newest handshake of a
	// peer, and the summary of the lists.
	RunState    string `json:"run_state,omitempty"`
	RunReason   string `json:"run_reason,omitempty"`
	RunReported string `json:"run_reported,omitempty"`
	LastContact string `json:"last_handshake,omitempty"`
	Summary     string `json:"summary"`
}

// WireGuardOffer is an offer of list_wireguard.
type WireGuardOffer struct {
	Target   string   `json:"target"` // profile <name> or group <name>
	Bridges  []string `json:"bridges"`
	Groups   string   `json:"groups"`
	Approval string   `json:"approval"`
}

// WireGuardPeer is a peer of list_wireguard.
type WireGuardPeer struct {
	Name      string `json:"name"`
	Bridge    string `json:"bridge"`
	Owner     string `json:"owner"` // a login, or profile <name>
	State     string `json:"state"`
	Summary   string `json:"summary"`
	Created   string `json:"created"`
	End       string `json:"end,omitempty"`
	IdleAt    string `json:"idle_at,omitempty"`
	AccessEnd string `json:"access_end,omitempty"` // the end of the network access of the peer (plan 68 §4.7)
	LastSeen  string `json:"last_handshake,omitempty"`
	Address4  string `json:"address4,omitempty"`
	Address6  string `json:"address6,omitempty"`
	PublicKey string `json:"public_key"`
	Groups    string `json:"groups"`
	Outdated  bool   `json:"outdated"`
}

// WireGuardOffered is a bridge on which the user can add own peers.
type WireGuardOffered struct {
	Bridge   string `json:"bridge"`
	Groups   string `json:"groups"`
	Approval string `json:"approval"`
}

func ms(v int64) string {
	if v == 0 {
		return ""
	}
	return time.UnixMilli(v).UTC().Format(time.RFC3339)
}

func (t *tools) listWireGuard(ctx context.Context, _ struct{}) (WireGuardList, error) {
	v, err := t.b.WireGuard(ctx)
	if err != nil {
		return WireGuardList{}, err
	}
	out := WireGuardList{Range4: v.GetRange4(), Range6: v.GetRange6(), MaxLifetime: "off",
		PeersPerUser: v.GetPeersPerUser(), Bridges: []WireGuardBridge{}, Offers: []WireGuardOffer{},
		Peers: []WireGuardPeer{}, Offered: []WireGuardOffered{}}
	if d := v.GetMaxLifetimeMs(); d > 0 {
		out.MaxLifetime = fmt.Sprintf("%dd", d/int64(24*time.Hour/time.Millisecond))
	}
	for _, b := range v.GetBridges() {
		out.Bridges = append(out.Bridges, WireGuardBridge{Name: b.GetName(), Host: b.GetHostName(),
			ServerNode: b.GetServerNode(), HostState: b.GetHostState(), Hosted: b.GetHosted(), Endpoint: b.GetEndpoint(),
			Pool4: b.GetPool4(), Pool6: b.GetPool6(), PublicKey: b.GetPublicKey(), KeysAt: ms(b.GetKeysMs()),
			RekeyAsked: ms(b.GetRekeyMs()), DNSForward: b.GetDnsForward(), Peers: b.GetPeers(),
			RunState: b.GetRunState(), RunReason: b.GetRunReason(), RunReported: ms(b.GetRunReportedMs()),
			LastContact: ms(b.GetLastContactMs()), Summary: admin.WireGuardBridgeState(b)})
	}
	for _, o := range v.GetOffers() {
		out.Offers = append(out.Offers, WireGuardOffer{Target: o.GetTargetKind() + " " + o.GetTargetName(),
			Bridges: o.GetBridges(), Groups: o.GetGroups(), Approval: o.GetApproval()})
	}
	for _, p := range v.GetPeers() {
		owner := p.GetOwnerLogin()
		if owner == "" {
			owner = "profile " + p.GetOwnerProfile()
		}
		out.Peers = append(out.Peers, WireGuardPeer{Name: p.GetName(), Bridge: p.GetBridge(), Owner: owner,
			State: p.GetState(), Summary: admin.WireGuardPeerState(p), Created: ms(p.GetCreatedMs()),
			End: ms(p.GetEndMs()), IdleAt: ms(p.GetIdleAtMs()), AccessEnd: ms(p.GetAccessEndMs()),
			LastSeen: ms(p.GetSeenMs()), Address4: p.GetIp4(),
			Address6: p.GetIp6(), PublicKey: p.GetPublicKey(), Groups: p.GetGroups(), Outdated: p.GetOutdated()})
	}
	for _, o := range v.GetOffered() {
		out.Offered = append(out.Offered, WireGuardOffered{Bridge: o.GetBridge(), Groups: o.GetGroups(),
			Approval: o.GetApproval()})
	}
	return out, nil
}

// WireGuardPeerName is the input of get_wireguard_config.
type WireGuardPeerName struct {
	Peer string `json:"peer" jsonschema:"the name of the peer"`
}

// WireGuardConfig is the result of get_wireguard_config.
type WireGuardConfig struct {
	File string `json:"file" jsonschema:"the wg-quick file without the private key"`
}

func (t *tools) peerByName(ctx context.Context, name string) (*apiv1.WireGuardPeerInfo, error) {
	v, err := t.b.WireGuard(ctx)
	if err != nil {
		return nil, err
	}
	p := admin.WireGuardPeerByName(v, name)
	if p == nil {
		return nil, notFound("WireGuard peer", name, "list_wireguard", "peers")
	}
	return p, nil
}

func (t *tools) bridgeByName(ctx context.Context, name string) (*apiv1.WireGuardBridgeInfo, error) {
	v, err := t.b.WireGuard(ctx)
	if err != nil {
		return nil, err
	}
	b := admin.WireGuardBridgeByName(v, name)
	if b == nil {
		return nil, notFound("WireGuard bridge", name, "list_wireguard", "bridges")
	}
	return b, nil
}

func (t *tools) wireGuardConfig(ctx context.Context, in WireGuardPeerName) (WireGuardConfig, error) {
	p, err := t.peerByName(ctx, in.Peer)
	if err != nil {
		return WireGuardConfig{}, err
	}
	f, err := t.b.WireGuardPeerFile(ctx, p.GetId(), nil)
	return WireGuardConfig{File: f}, err
}

// WireGuardRangeInput is the input of propose_wireguard_range.
type WireGuardRangeInput struct {
	IPv4 string `json:"ipv4,omitempty" jsonschema:"the IPv4 range, for example 10.99.0.0/16 (/8 to /24); empty with ipv6: none"`
	IPv6 string `json:"ipv6,omitempty" jsonschema:"the IPv6 range, for example fd99::/48 (/32 to /64)"`
}

func (t *tools) proposeWireGuardRange(_ context.Context, in WireGuardRangeInput) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetWireGuardRanges{Cidr4: in.IPv4, Cidr6: in.IPv6})}, nil
}

// WireGuardGateInput is the input of propose_wireguard_gate.
type WireGuardGateInput struct {
	MaxLifetimeDays int  `json:"max_lifetime_days" jsonschema:"the maximum lifetime of a peer after its last renewal in days (1 to 90; 0: off)"`
	PeersPerUser    *int `json:"peers_per_user,omitempty" jsonschema:"the quota of a user on all bridges (0 to 100; default: the current quota)"`
}

func (t *tools) proposeWireGuardGate(ctx context.Context, in WireGuardGateInput) ([]*raftv1.Operation, error) {
	var q int
	if in.PeersPerUser != nil {
		q = *in.PeersPerUser
	} else { // S-423: the current quota
		v, err := t.b.WireGuard(ctx)
		if err != nil {
			return nil, err
		}
		q = int(v.GetPeersPerUser())
	}
	if in.MaxLifetimeDays < 0 || in.MaxLifetimeDays > 90 || q < 0 || q > 100 {
		return nil, errors.New("max_lifetime_days is 0 to 90, peers_per_user 0 to 100")
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetWireGuardGate{
		MaxLifetimeMs: (time.Duration(in.MaxLifetimeDays) * 24 * time.Hour).Milliseconds(), PeersPerUser: int32(q)})}, nil
}

// WireGuardBridgeInput is the input of propose_wireguard_bridge_put.
type WireGuardBridgeInput struct {
	Name       string `json:"name" jsonschema:"the name of the bridge: a DNS label (wireguard:<name> in the policy)"`
	Host       string `json:"host" jsonschema:"the device or server node that runs the bridge (it does not change)"`
	Endpoint   string `json:"endpoint" jsonschema:"host:port for the clients ([IPv6]:port for an address)"`
	DNSForward bool   `json:"dns_forward,omitempty" jsonschema:"the DNS of the bridge forwards the names outside the zone"`
}

func (t *tools) proposeWireGuardBridgePut(ctx context.Context, in WireGuardBridgeInput) ([]*raftv1.Operation, error) {
	device, node, err := t.hostID(ctx, in.Host)
	if err != nil {
		return nil, err
	}
	v, err := t.b.WireGuard(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.PutWireGuardBridge{Name: in.Name, DeviceId: device, NodeId: node, Endpoint: in.Endpoint,
		DnsForward: in.DNSForward}
	if b := admin.WireGuardBridgeByName(v, in.Name); b != nil {
		op.Id = b.GetId()
	} else if op.Id, err = t.b.NewID(ids.WireGuardBridge); err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

func (t *tools) proposeWireGuardBridgeRemove(ctx context.Context, in NameInput) ([]*raftv1.Operation, error) {
	b, err := t.bridgeByName(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.DeleteWireGuardBridge{Id: b.GetId()})}, nil
}

func (t *tools) proposeWireGuardBridgeRekey(ctx context.Context, in NameInput) ([]*raftv1.Operation, error) {
	b, err := t.bridgeByName(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.RekeyWireGuardBridge{Id: b.GetId()})}, nil
}

// WireGuardOfferInput is the input of propose_wireguard_offer.
type WireGuardOfferInput struct {
	Profile  string   `json:"profile,omitempty" jsonschema:"the profile of the offer (or group)"`
	Group    string   `json:"group,omitempty" jsonschema:"the group of the offer (or profile)"`
	Bridges  []string `json:"bridges,omitempty" jsonschema:"the offered bridges (empty with clear)"`
	Groups   string   `json:"groups,omitempty" jsonschema:"none (default): the peers are only wireguard:<bridge>; inherit: also the groups of the owner"`
	Approval string   `json:"approval,omitempty" jsonschema:"admin (default): a new peer waits for an approver; none: active at once" enum:"admin,none"`
	Clear    bool     `json:"clear,omitempty" jsonschema:"remove the offer"`
}

func (t *tools) proposeWireGuardOffer(ctx context.Context, in WireGuardOfferInput) ([]*raftv1.Operation, error) {
	if (in.Profile == "") == (in.Group == "") || (len(in.Bridges) == 0) != in.Clear {
		return nil, errors.New("exactly one of profile and group, and bridges or clear")
	}
	op := &raftv1.SetWireGuardOffer{Clear: in.Clear}
	if !in.Clear {
		op.Groups, op.Approval = in.Groups, in.Approval
		if op.Groups == "" {
			op.Groups = "none"
		}
		if op.Approval == "" {
			op.Approval = "admin"
		}
		for _, n := range in.Bridges {
			b, err := t.bridgeByName(ctx, n)
			if err != nil {
				return nil, err
			}
			op.BridgeIds = append(op.BridgeIds, b.GetId())
		}
	}
	if in.Profile != "" {
		p, err := t.b.Profile(ctx, in.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, notFound("profile", in.Profile, "list_profiles", "profiles")
		}
		op.TargetKind, op.TargetId = "profile", p.GetId()
	} else {
		id, err := t.b.GroupID(ctx, in.Group)
		if err != nil {
			return nil, err
		}
		op.TargetKind, op.TargetId = "group", id
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

// WireGuardPeerInput is the input of propose_wireguard_peer_add.
type WireGuardPeerInput struct {
	Name      string `json:"name" jsonschema:"the name of the peer: a DNS label, unique with the device names"`
	Bridge    string `json:"bridge" jsonschema:"the bridge of the peer"`
	PublicKey string `json:"public_key" jsonschema:"the public key of the client (wg pubkey), 32 bytes in base64"`
	User      string `json:"user,omitempty" jsonschema:"an admin: the login of the owner (default: the user of the session)"`
	Profile   string `json:"profile,omitempty" jsonschema:"an admin: the profile that owns the peer"`
}

func (t *tools) proposeWireGuardPeerAdd(ctx context.Context, in WireGuardPeerInput) ([]*raftv1.Operation, error) {
	if in.PublicKey == "" {
		return nil, errors.New("public_key is necessary: the client makes its key pair (wg genkey | wg pubkey)")
	}
	op, _, err := t.b.AddWireGuardPeerOp(ctx, admin.WireGuardPeerSpec{Name: in.Name, Bridge: in.Bridge,
		User: in.User, Profile: in.Profile, PublicKey: in.PublicKey})
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

// WireGuardPeerActionInput is the input of propose_wireguard_peer.
type WireGuardPeerActionInput struct {
	Peer      string `json:"peer,omitempty" jsonschema:"the name of the peer (not with renew_all)"`
	Action    string `json:"action" jsonschema:"renew, renew_all (all own peers in one change set), rekey, revoke or approve" enum:"renew,renew_all,rekey,revoke,approve"`
	PublicKey string `json:"public_key,omitempty" jsonschema:"rekey: the new public key of the client (wg pubkey)"`
}

func (t *tools) proposeWireGuardPeer(ctx context.Context, in WireGuardPeerActionInput) ([]*raftv1.Operation, error) {
	if in.Action == "renew_all" { // plan 68 §4.7, question 604: "Renew all my peers", one step-up
		if in.Peer != "" {
			return nil, errors.New("renew_all renews all own peers: give no peer")
		}
		v, err := t.b.WireGuard(ctx)
		if err != nil {
			return nil, err
		}
		who, err := t.b.WhoAmI(ctx)
		if err != nil {
			return nil, err
		}
		return admin.RenewAllWireGuardPeers(v, who.GetLogin())
	}
	p, err := t.peerByName(ctx, in.Peer)
	if err != nil {
		return nil, err
	}
	switch in.Action {
	case "renew":
		return []*raftv1.Operation{admin.Op(&raftv1.RenewWireGuardPeer{Id: p.GetId()})}, nil
	case "revoke":
		return []*raftv1.Operation{admin.Op(&raftv1.RevokeWireGuardPeer{Id: p.GetId()})}, nil
	case "approve":
		return []*raftv1.Operation{admin.Op(&raftv1.ApproveWireGuardPeer{Id: p.GetId()})}, nil
	case "rekey":
		if in.PublicKey == "" {
			return nil, errors.New("rekey needs public_key: the client makes its key pair")
		}
		op, _, err := admin.RekeyWireGuardPeerOp(p.GetId(), in.PublicKey)
		if err != nil {
			return nil, err
		}
		return []*raftv1.Operation{admin.Op(op)}, nil
	}
	return nil, fmt.Errorf("action %q: renew, renew_all, rekey, revoke or approve", in.Action)
}

package admin

// The WireGuard bridges (plan 58): the views for the frontends.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/wgconf"
)

// WireGuard returns the ranges, the gate, the bridges, the offers and the peers (a user without a read role: the own
// peers and the offered bridges).
func (c *Client) WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error) {
	var out *apiv1.ListWireGuardResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListWireGuard(ctx, connect.NewRequest(&apiv1.ListWireGuardRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// WireGuardPeerConfig returns the values of the configuration file of a peer (its owner or a reader).
func (c *Client) WireGuardPeerConfig(ctx context.Context, peerID string) (*apiv1.GetWireGuardPeerConfigResponse, error) {
	var out *apiv1.GetWireGuardPeerConfigResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.GetWireGuardPeerConfig(ctx, connect.NewRequest(&apiv1.GetWireGuardPeerConfigRequest{PeerId: peerID}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// WireGuardBridgeByName returns the bridge with the name from the view (nil: none).
func WireGuardBridgeByName(v *apiv1.ListWireGuardResponse, name string) *apiv1.WireGuardBridgeInfo {
	for _, b := range v.GetBridges() {
		if b.GetName() == name {
			return b
		}
	}
	return nil
}

// WireGuardPeerByName returns the peer with the name that is not ended (else the newest ended one) from the view.
func WireGuardPeerByName(v *apiv1.ListWireGuardResponse, name string) *apiv1.WireGuardPeerInfo {
	var ended *apiv1.WireGuardPeerInfo
	for _, p := range v.GetPeers() {
		if p.GetName() != name {
			continue
		}
		if p.GetState() != "ended" {
			return p
		}
		if ended == nil || p.GetEndedMs() > ended.GetEndedMs() {
			ended = p
		}
	}
	return ended
}

// WireGuardPeerSpec is a new peer: its name, its bridge, its owner (the caller when both are empty) and the public key
// of the client (empty: the frontend makes the key pair).
type WireGuardPeerSpec struct {
	Name, Bridge, User, Profile, PublicKey string
}

// AddWireGuardPeerOp makes the operation of a new peer. Without a public key it makes a key pair: private is the key
// for the configuration file (only in this frontend; the state never has it).
func (c *Client) AddWireGuardPeerOp(ctx context.Context, s WireGuardPeerSpec) (op *raftv1.AddWireGuardPeer,
	private []byte, err error) {
	v, err := c.WireGuard(ctx)
	if err != nil {
		return nil, nil, err
	}
	b := WireGuardBridgeByName(v, s.Bridge)
	if b == nil {
		return nil, nil, fmt.Errorf("no WireGuard bridge %q", s.Bridge)
	}
	op = &raftv1.AddWireGuardPeer{Name: s.Name, BridgeId: b.GetId()}
	switch {
	case s.User != "" && s.Profile != "":
		return nil, nil, errors.New("a peer has one owner: a user or a profile")
	case s.Profile != "":
		p, err := c.Profile(ctx, s.Profile)
		if err != nil {
			return nil, nil, err
		}
		if p == nil {
			return nil, nil, fmt.Errorf("no profile %q", s.Profile)
		}
		op.OwnerProfileId = p.GetId()
	case s.User != "":
		if op.OwnerUserId, err = c.UserID(ctx, s.User); err != nil {
			return nil, nil, err
		}
	default:
		me, err := c.WhoAmI(ctx)
		if err != nil {
			return nil, nil, err
		}
		op.OwnerUserId = me.GetUserId()
	}
	if op.PublicKey, private, op.KeyByFrontend, err = peerKey(s.PublicKey); err != nil {
		return nil, nil, err
	}
	if op.Id, err = c.NewID(ids.WireGuardPeer); err != nil {
		return nil, nil, err
	}
	return op, private, nil
}

// RekeyWireGuardPeerOp makes the operation of a new key of a peer (publicKey empty: a key pair of the frontend).
func RekeyWireGuardPeerOp(peerID, publicKey string) (*raftv1.RekeyWireGuardPeer, []byte, error) {
	pub, private, byFrontend, err := peerKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	return &raftv1.RekeyWireGuardPeer{Id: peerID, PublicKey: pub, KeyByFrontend: byFrontend}, private, nil
}

// peerKey checks the public key of a client, or makes a key pair.
func peerKey(public string) (pub string, private []byte, byFrontend bool, err error) {
	if public == "" {
		priv, p, err := wgconf.NewKey()
		if err != nil {
			return "", nil, false, err
		}
		return base64.StdEncoding.EncodeToString(p), priv, true, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(public))
	if err != nil || len(raw) != 32 {
		return "", nil, false, errors.New("the public key: 32 bytes in base64 (wg pubkey)")
	}
	return base64.StdEncoding.EncodeToString(raw), nil, false, nil
}

// WireGuardPeerFile returns the wg-quick file of a peer (private: the key that this frontend made, or nil).
func (c *Client) WireGuardPeerFile(ctx context.Context, peerID string, private []byte) (string, error) {
	r, err := c.WireGuardPeerConfig(ctx, peerID)
	if err != nil {
		return "", err
	}
	cfg, err := wgconf.FromResponse(r, private)
	if err != nil {
		return "", err
	}
	return cfg.File()
}

// WireGuardBridgeState is the state of a bridge for a frontend: the capability and the keys, then the state that the
// host reports (S-430) with the newest handshake of a peer. A bridge on a server node has its state in the metrics of
// that node.
func WireGuardBridgeState(b *apiv1.WireGuardBridgeInfo) string {
	switch {
	case !b.GetHosted():
		return "the host can not run a bridge (it does not report the capability)"
	case b.GetPublicKey() == "":
		return "waits for the keys of the host"
	case b.GetRekeyMs() != 0:
		return "new keys asked " + time.UnixMilli(b.GetRekeyMs()).UTC().Format(time.RFC3339)
	case b.GetServerNode():
		return "keys recorded; the state is in the metric magrathea_wireguard_bridge_up of the server node " +
			b.GetHostName()
	case b.GetRunState() == "":
		return "keys recorded; the host does not report the state (an agent before 0.52)"
	}
	s := "runs"
	if t := RunStateText(b.GetRunState(), b.GetRunReason(), b.GetRunReportedMs()); t != "" {
		s = t
		if b.GetRunState() == "unknown" {
			s = "the state " + t
		}
	}
	if c := b.GetLastContactMs(); c > 0 {
		s += ", last handshake " + time.UnixMilli(c).UTC().Format(time.RFC3339)
	}
	return s
}

// WireGuardBridgeRuns reports whether a bridge runs, or no state is known (a server node, an older agent).
func WireGuardBridgeRuns(b *apiv1.WireGuardBridgeInfo) bool {
	return b.GetHosted() && b.GetPublicKey() != "" && (b.GetRunState() == "" || b.GetRunState() == "runs")
}

// WireGuardPeerState is the state of a peer for a frontend: the state, the end, the idle time, the last handshake and
// the outdated configuration.
func WireGuardPeerState(p *apiv1.WireGuardPeerInfo) string {
	return WireGuardPeerStateAt(p, time.Now())
}

// WireGuardPeerStateAt is WireGuardPeerState at now (its time zone): the end of the network access of the peer has the
// time of day when it is today or tomorrow (plan 68 §4.5), else the date.
func WireGuardPeerStateAt(p *apiv1.WireGuardPeerInfo, now time.Time) string {
	s := p.GetState()
	day := func(ms int64) string { return time.UnixMilli(ms).In(now.Location()).Format("2006-01-02") }
	minute := func(ms int64) string {
		if t := time.UnixMilli(ms); t.Sub(now) > statemodel.ShortLimit+12*time.Hour || now.Sub(t) > statemodel.ShortLimit {
			return day(ms)
		}
		return devclient.AccessTime(ms, now)
	}
	switch s {
	case "active":
		end := p.GetEndMs()
		if a := p.GetAccessEndMs(); a > 0 && a < end { // plan 68 §4.7: the end of the network access of the peer
			s, end = s+", network access until "+minute(a), a
		} else {
			s += ", until " + day(end)
		}
		if at := p.GetIdleAtMs(); at > 0 && at < end {
			s += ", idle from " + day(at)
		}
	case "access-ended":
		s = "network access ended at " + minute(p.GetAccessEndMs()) + " (renew it)"
	case "idle":
		s += " since " + day(p.GetIdleAtMs()) + " (renew it)"
	case "ended":
		s += " " + day(p.GetEndedMs())
	case "pending":
		s += " (waits for an approver)"
	}
	if p.GetSeenMs() > 0 {
		s += ", last handshake " + day(p.GetSeenMs())
	}
	if p.GetOutdated() {
		s += ", configuration outdated (the bridge has a new key: get the configuration again)"
	}
	return s
}

// RenewAllWireGuardPeers returns the renewals of all peers of the user login that a renewal can extend: not a peer
// that waits for an approver, not an ended peer (plan 68 §4.7, question 604: "Renew all my peers"). The frontends
// submit them in one change set: one step-up for all peers. Each renewal starts a new network access of the peer.
func RenewAllWireGuardPeers(v *apiv1.ListWireGuardResponse, login string) ([]*raftv1.Operation, error) {
	var ops []*raftv1.Operation
	for _, p := range v.GetPeers() {
		if p.GetOwnerLogin() == "" || p.GetOwnerLogin() != login || p.GetState() == "pending" || p.GetState() == "ended" {
			continue
		}
		ops = append(ops, Op(&raftv1.RenewWireGuardPeer{Id: p.GetId()}))
	}
	if len(ops) == 0 {
		return nil, errors.New("you have no WireGuard peer to renew")
	}
	return ops, nil
}

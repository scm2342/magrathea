// Package server is the Magrathea API of a node (plans/02, plans/03, plans/16, plans/18): EnrollService and
// AgentService over Connect, with TLS pins and signed requests. It reads the local replica of the state, and
// writes through Raft (internal/raftnode).
package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/netip"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// Defaults of a new network (plans/08, plans/13, plans/15).
const (
	DefaultAPIPort            = 4242
	DefaultCALifetime         = 2 * 365 * 24 * time.Hour
	DefaultInvitationLifetime = 24 * time.Hour
)

// NetworkParams are the inputs of `server init`.
type NetworkParams struct {
	Name         string   // network name (DNS label)
	NodeName     string   // name of the first node (DNS label)
	Endpoints    []string // Nebula UDP endpoints of the node (host:port)
	APIEndpoints []string // API endpoints of the node (https://host:port; the other nodes dial them, plans/23)
	Cidr4        netip.Prefix
	Cidr6        netip.Prefix
	DNSZone      string // default <name>.internal
	OwnerLogin   string
	OwnerName    string         // display name; default the login
	Root         sign.Signer    // the offline root; nil: no root
	Avoid        []netip.Prefix // networks of the host, for the random cidr4 (plans/15)
	Now          time.Time
	Rand         io.Reader // default crypto/rand
}

// Network is the result of NewNetwork: the secrets of the first node, and the first Raft entry.
type Network struct {
	NetworkID         string
	NodeID            string
	NodeKey           ed25519.PrivateKey // node key: API, Raft commands, TLS (plans/16)
	VoteKey           ed25519.PrivateKey // vote key: only the manifests (ADR-0048)
	CA                *pki.CA            // node CA; the private key stays on the node
	Manifest          *signv1.Signed     // version 1
	Fingerprint       []byte             // SHA-256 of the body of manifest version 1: the trust anchor
	TLSPin            []byte
	InitEntry         []byte         // the InitNetwork envelope for Raft
	NodeCert          *signv1.Signed // the root signs the node key (with an offline root; plans/16), else nil
	OwnerToken        string         // the owner invitation: shown once, only its hash is stored
	OwnerTokenExpires time.Time
}

// NewNetwork makes the keys, the CA, manifest version 1 and the InitNetwork command of a new network.
func NewNetwork(p NetworkParams) (*Network, error) {
	if p.Rand == nil {
		p.Rand = rand.Reader
	}
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	if p.DNSZone == "" {
		p.DNSZone = p.Name + ".internal"
	}
	if p.OwnerLogin == "any" {
		// F19: Nebula reads the group any as each host; a login is a group too (u:<login>).
		return nil, errors.New("server: the login any is reserved")
	}
	if p.OwnerName == "" {
		p.OwnerName = p.OwnerLogin
	}
	var err error
	if !p.Cidr4.IsValid() {
		if p.Cidr4, err = RandomCidr4(p.Rand, p.Avoid); err != nil {
			return nil, err
		}
	}
	if !p.Cidr6.IsValid() {
		if p.Cidr6, err = RandomULA(p.Rand); err != nil {
			return nil, err
		}
	}
	newID := func(prefix string) (string, error) { return ids.NewFrom(prefix, p.Now, p.Rand) }
	n := &Network{}
	if n.NetworkID, err = newID(ids.Network); err != nil {
		return nil, err
	}
	if n.NodeID, err = newID(ids.Node); err != nil {
		return nil, err
	}
	if _, n.NodeKey, err = ed25519.GenerateKey(p.Rand); err != nil {
		return nil, err
	}
	if _, n.VoteKey, err = ed25519.GenerateKey(p.Rand); err != nil {
		return nil, err
	}
	if n.CA, err = pki.NewCA(p.NodeName+"."+p.DNSZone, DefaultCALifetime, p.Now); err != nil {
		return nil, err
	}
	caPEM, err := n.CA.Cert.MarshalPEM()
	if err != nil {
		return nil, err
	}
	if n.TLSPin, err = tlspin.Pin(n.NodeKey.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	m := &signv1.Manifest{
		VersionFormat: 1, NetworkId: n.NetworkID, CreatedMs: p.Now.UnixMilli(),
		// Release 0.18 (question 179): a new network requires the entitlements in the signers from the start.
		EntitlementsRequired: true,
		// Release 0.26 (S-10, ADR-0058): the manifest has the credential nodes from the start; the first node is one.
		CredentialRoles: true,
		Nodes: []*signv1.ManifestNode{{
			Id: n.NodeID, Name: p.NodeName, Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: n.NodeKey.Public().(ed25519.PublicKey), TlsSpkiHash: n.TLSPin, CaCertificate: caPEM,
			Endpoints: p.Endpoints, ApiEndpoints: p.APIEndpoints, VotePubkey: n.VoteKey.Public().(ed25519.PublicKey),
			Credential: true,
		}},
	}
	nodeSigner := signer.NodeSigner(n.NodeKey)
	if p.Root != nil {
		m.RootPubkey = p.Root.Public().Key
	}
	body, err := manifest.First(m)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body) // the network fingerprint (manifest.Fingerprint)
	n.Fingerprint = sum[:]
	if p.Root == nil {
		// The vote key, and the node key for the agents before release 0.14 (ADR-0048).
		if n.Manifest, err = sign.Sign(sign.PurposeManifest, body, signer.VoteSigner(n.VoteKey), nodeSigner); err != nil {
			return nil, err
		}
	} else {
		// The root signs the manifest and the NodeCert in one batch: a detached root needs one request (ADR-0044).
		// The NodeCert is valid as long as the node CA (a new node key needs a new NodeCert).
		ncBody, err := joindesc.NodeCertBody(n.NodeID, n.NodeKey.Public().(ed25519.PublicKey), n.Fingerprint, n.CA.Cert.NotAfter())
		if err != nil {
			return nil, err
		}
		signed, err := sign.SignBodies(p.Root, []sign.Purpose{sign.PurposeManifest, sign.PurposeNodeCert}, [][]byte{body, ncBody})
		if err != nil {
			return nil, err
		}
		n.Manifest, n.NodeCert = signed[0], signed[1]
	}

	userID, err := newID(ids.User)
	if err != nil {
		return nil, err
	}
	tokenID, err := newID(ids.Token)
	if err != nil {
		return nil, err
	}
	if n.OwnerToken, err = NewToken(p.Rand); err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(n.OwnerToken))
	n.OwnerTokenExpires = p.Now.Add(DefaultInvitationLifetime)
	cmd := &raftv1.InitNetwork{
		NetworkId: n.NetworkID, Name: p.Name, Cidr4: p.Cidr4.String(), Cidr6: p.Cidr6.String(), DnsZone: p.DNSZone,
		Manifest: n.Manifest, TimeMs: p.Now.UnixMilli(),
		Owner: &raftv1.CreateUser{Id: userID, Login: p.OwnerLogin, DisplayName: p.OwnerName, Roles: []string{"owner"}},
		OwnerInvitation: &raftv1.CreateToken{Id: tokenID, Hash: hash[:], Kind: "user", UserId: userID,
			ApprovalMode: "auto", MaxUses: 1, ExpiresMs: n.OwnerTokenExpires.UnixMilli()},
		AuthMethods:      fsm.DefaultAuthMethods,
		LocalCredentials: fsm.LocalCredentialsRefused,
	}
	// Plan 47 §6.2 (question 339): a new network requires the carrier grant.
	if cmd.CarrierDocumentId, err = ids.NewFrom(ids.Document, p.Now, p.Rand); err != nil {
		return nil, err
	}
	if n.InitEntry, err = nodeCommand(nodeSigner, n.NodeID, raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK, cmd); err != nil {
		return nil, err
	}
	return n, nil
}

// nodeCommand makes a Raft envelope that the node signs (purpose raft-command, plans/16).
func nodeCommand(s sign.Signer, nodeID string, t raftv1.CommandType, cmd proto.Message) ([]byte, error) {
	signed, err := sign.SignMessage(sign.PurposeRaftCommand, cmd, s)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(&raftv1.Envelope{Version: 1, Type: t, Payload: signed.GetBody(), Signer: nodeID,
		Signatures: signed.GetSignatures()})
}

// NewToken returns a new token value: 256 random bits (plans/03: at least 128).
func NewToken(r io.Reader) (string, error) { return joindesc.NewToken(r) }

// RandomCidr4 returns a random /16 in 10.0.0.0/8 (plans/15, question 68): not 10.0–10.15, 10.23 and 10.42, and
// not overlapping a network in avoid.
func RandomCidr4(r io.Reader, avoid []netip.Prefix) (netip.Prefix, error) {
	var b [1]byte
	for range 1000 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.Prefix{}, err
		}
		if b[0] < 16 || b[0] == 23 || b[0] == 42 {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, b[0], 0, 0}), 16)
		free := true
		for _, a := range avoid {
			if a.Overlaps(p) {
				free = false
			}
		}
		if free {
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("server: no free /16 in 10.0.0.0/8; set the network")
}

// RandomULA returns a random IPv6 ULA /64 (RFC 4193: fd + 40 random bits, subnet 0).
func RandomULA(r io.Reader) (netip.Prefix, error) {
	var a [16]byte
	a[0] = 0xfd
	if _, err := io.ReadFull(r, a[1:6]); err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(netip.AddrFrom16(a), 64), nil
}

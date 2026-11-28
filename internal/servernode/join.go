package servernode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nodejoin"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// PrepareOptions are the inputs of `server prepare-join`.
type PrepareOptions struct {
	Dir             string
	Name            string   // the name of the new node (a DNS label)
	NebulaEndpoints []string // host:port of Nebula (UDP)
	NodeConfig               // Listen, APIPort, APIEndpoints, NebulaSocket, …
	Now             func() time.Time
}

// PrepareJoin makes the keys of a new server node and its signed request (plans/23): the request has only public
// data. It returns the request text (MGN1:…).
func PrepareJoin(o PrepareOptions) (string, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if _, err := os.Stat(filepath.Join(o.Dir, "node.json")); err == nil {
		return "", fmt.Errorf("servernode: %s already has a node", o.Dir)
	}
	for _, d := range []string{"", "keys", "nebula"} {
		if err := os.MkdirAll(filepath.Join(o.Dir, d), 0o750); err != nil {
			return "", err
		}
	}
	now := o.Now()
	id, err := ids.New(ids.Node, now)
	if err != nil {
		return "", err
	}
	_, nodeKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	_, voteKey, err := ed25519.GenerateKey(rand.Reader) // ADR-0048
	if err != nil {
		return "", err
	}
	voteDER, err := x509.MarshalPKCS8PrivateKey(voteKey)
	if err != nil {
		return "", err
	}
	ca, err := pki.NewCA(o.Name, server.DefaultCALifetime, now)
	if err != nil {
		return "", err
	}
	caCert, caKey, err := ca.MarshalPEM()
	if err != nil {
		return "", err
	}
	_, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return "", err
	}
	credPub, credPriv, err := credential.GenerateKey()
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(nodeKey)
	if err != nil {
		return "", err
	}
	pin, err := tlspin.Pin(nodeKey.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	req := &signv1.NodeJoinRequest{Version: 1, NodeId: id, Name: o.Name, ApiPubkey: nodeKey.Public().(ed25519.PublicKey),
		TlsSpkiHash: pin, CaCertificate: caCert, Endpoints: o.NebulaEndpoints, ApiEndpoints: o.APIEndpoints,
		CreatedMs: now.UnixMilli(), CredentialSharePubkey: credPub[:], VotePubkey: voteKey.Public().(ed25519.PublicKey)}
	signed, err := sign.SignMessage(sign.PurposeNodeJoin, req, signer.NodeSigner(nodeKey))
	if err != nil {
		return "", err
	}
	raw, err := proto.Marshal(signed)
	if err != nil {
		return "", err
	}
	o.NodeID = id
	nb, err := json.MarshalIndent(o.NodeConfig, "", "  ")
	if err != nil {
		return "", err
	}
	for _, f := range []struct {
		name    string
		content []byte
		mode    os.FileMode
	}{
		{"keys/node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600},
		{"keys/vote.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: voteDER}), 0o600},
		{"keys/ca.crt", caCert, 0o640},
		{"keys/ca.key", caKey, 0o600},
		{"keys/nebula.key", pki.MarshalNebulaPrivateKeyPEM(nebPriv), 0o640},
		// The own key of the node for the share of the credential key (plans/07, plans/23). It is not the credential
		// key of the network (keys/credential.key): the node is not a credential node yet.
		{"keys/credential-share.key", pem.EncodeToMemory(&pem.Block{Type: "MAGRATHEA CREDENTIAL SHARE KEY", Bytes: credPriv[:]}), 0o600},
		{"join-request.pb", raw, 0o640},
		// The node configuration without the network: `server join` completes it.
		{"node-pending.json", nb, 0o640},
	} {
		if err := generation.WriteFileAtomic(filepath.Join(o.Dir, f.name), f.content, f.mode); err != nil {
			return "", err
		}
	}
	return nodejoin.Encode(raw), nil
}

// Join completes a prepared node after `admin node add` (plans/23): it gets the manifest chain from a node of the
// cluster (address https://host:port), checks it against the fingerprint, and checks that the newest manifest has
// this node with its keys. Then `server run` starts Raft without state; the leader sends the snapshot.
func Join(ctx context.Context, dir, address, fingerprintHex string) (*NodeConfig, error) {
	fp, err := hex.DecodeString(fingerprintHex)
	if err != nil || len(fp) != 32 {
		return nil, errors.New("servernode: the network fingerprint is 64 hex characters")
	}
	var cfg NodeConfig
	b, err := os.ReadFile(filepath.Join(dir, "node-pending.json"))
	if err != nil {
		return nil, fmt.Errorf("servernode: no prepared node in %s (server prepare-join): %w", dir, err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "join-request.pb"))
	if err != nil {
		return nil, err
	}
	s := &signv1.Signed{}
	if err := proto.Unmarshal(raw, s); err != nil {
		return nil, err
	}
	req := &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(s.GetBody(), req); err != nil {
		return nil, err
	}
	// The chain: TLS without a pin is enough, because the fingerprint and the signatures are the trust.
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}} // the manifest chain is checked below
	resp, err := apiv1connect.NewEnrollServiceClient(hc, strings.TrimSuffix(address, "/")).GetNetworkManifests(ctx,
		connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
	if err != nil {
		return nil, fmt.Errorf("servernode: manifests of %s: %w", address, err)
	}
	ms := resp.Msg.GetManifests()
	if len(ms) == 0 {
		return nil, errors.New("servernode: no manifest")
	}
	chain, err := manifest.New(ms[0], fp)
	if err != nil {
		return nil, fmt.Errorf("servernode: manifest version 1: %w", err)
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return nil, fmt.Errorf("servernode: manifest chain: %w", err)
		}
	}
	cur := chain.Current()
	var me *signv1.ManifestNode
	for _, n := range cur.GetNodes() {
		if n.GetId() == req.GetNodeId() {
			me = n
		}
	}
	if me == nil || !bytes.Equal(me.GetApiPubkey(), req.GetApiPubkey()) || !bytes.Equal(me.GetTlsSpkiHash(), req.GetTlsSpkiHash()) ||
		!bytes.Equal(me.GetVotePubkey(), req.GetVotePubkey()) {
		return nil, errors.New("servernode: the newest manifest has not this node yet: add it with `magrathea admin node add`")
	}
	if err := os.MkdirAll(filepath.Join(dir, "trust"), 0o750); err != nil {
		return nil, err
	}
	for i, m := range chain.Signed(0) {
		mb, err := proto.Marshal(m)
		if err != nil {
			return nil, err
		}
		if err := generation.WriteFileAtomic(filepath.Join(dir, "trust", strconv.Itoa(i+1)+".pb"), mb, 0o640); err != nil {
			return nil, err
		}
	}
	cfg.NetworkID, cfg.Fingerprint = cur.GetNetworkId(), fingerprintHex
	cfg.Join = true
	nb, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	// node.json last: its presence means a complete node; Join says that Raft starts without state.
	if err := generation.WriteFileAtomic(filepath.Join(dir, "node.json"), nb, 0o640); err != nil {
		return nil, err
	}
	os.Remove(filepath.Join(dir, "node-pending.json"))
	return &cfg, nil
}

// trustChain reads the manifest chain that Join stored (the peers before the state exists).
func trustChain(dir string) []*signv1.Signed {
	var out []*signv1.Signed
	for i := 1; ; i++ {
		b, err := os.ReadFile(filepath.Join(dir, "trust", strconv.Itoa(i)+".pb"))
		if err != nil {
			return out
		}
		s := &signv1.Signed{}
		if proto.Unmarshal(b, s) != nil {
			return out
		}
		out = append(out, s)
	}
}

// apiHostPort returns host:port of an API endpoint (https://host:port).
func apiHostPort(e string) (string, bool) {
	u, err := url.Parse(e)
	if err != nil || u.Host == "" {
		return "", false
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return net.JoinHostPort(u.Host, "443"), true
	}
	return u.Host, true
}

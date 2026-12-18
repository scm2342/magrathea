package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// The WireGuard bridges that this device hosts (plan 58 §9): the agent makes the keys of each bridge (a Nebula key for
// the bridge identity and the WireGuard key), records them with a statement signed by the device key, gets the
// certificate of the identity, and writes the files of the bridge into the generation. The unit magrathea-wgbridge
// runs the bridges (package wgbridge/runner).

// bridgeKeys are the keys of the bridges in the key directory of the device: encrypted with the wrapping key
// nebula-key when the device keys are encrypted (ADR-0062; the unit magrathea-wgbridge loads the same credential),
// else plain files (0640: the group magrathea of the bridge unit).
type bridgeKeys struct {
	dir string
	ks  *keystore.Store // nil: plain files
}

// errNoBridgeKeys: this platform has no WireGuard bridges (only Linux with the key files of the agent).
var errNoBridgeKeys = errors.New("this device can not host a WireGuard bridge (only Linux)")

func (a *Agent) bridgeKeys() (*bridgeKeys, error) {
	switch k := a.opt.Keys.(type) {
	case SealedKeys:
		ks, err := keystore.New(k.Dir, k.Nebula)
		if err != nil {
			return nil, err
		}
		return &bridgeKeys{dir: k.Dir, ks: ks}, nil
	case FileKeys:
		return &bridgeKeys{dir: k.Dir}, nil
	}
	return nil, errNoBridgeKeys
}

// name is the file name of a key of a bridge (ext: wgbridge.WGKeyExt or wgbridge.NebKeyExt).
func (k *bridgeKeys) name(id, ext string) string {
	if k.ks != nil {
		return id + ext + wgbridge.SealedExt
	}
	return id + ext
}

func (k *bridgeKeys) path(id, ext string) string { return filepath.Join(k.dir, k.name(id, ext)) }

func (k *bridgeKeys) read(id, ext string) ([]byte, error) {
	if k.ks != nil {
		return k.ks.Read(k.name(id, ext))
	}
	return os.ReadFile(k.path(id, ext))
}

func (k *bridgeKeys) write(id, ext string, b []byte) error {
	if k.ks != nil {
		return k.ks.WriteMode(k.name(id, ext), b, 0o640)
	}
	return generation.WriteFileAtomic(k.path(id, ext), b, 0o640)
}

// publics returns the public keys of the bridge: the Nebula key (32 bytes) and the WireGuard key (base64). Without
// keys (or with only one of them), it makes both new keys.
func (k *bridgeKeys) publics(id string) (neb []byte, wg string, err error) {
	nebPEM, errN := k.read(id, wgbridge.NebKeyExt)
	wgRaw, errW := k.read(id, wgbridge.WGKeyExt)
	if errN == nil && errW == nil {
		if neb, err = NebulaPublicOf(nebPEM); err != nil {
			return nil, "", fmt.Errorf("the Nebula key of bridge %s: %w", id, err)
		}
		priv, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(wgRaw)))
		if err != nil {
			return nil, "", fmt.Errorf("the WireGuard key of bridge %s: %w", id, err)
		}
		sk, err := ecdh.X25519().NewPrivateKey(priv)
		if err != nil {
			return nil, "", fmt.Errorf("the WireGuard key of bridge %s: %w", id, err)
		}
		return neb, base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
	}
	if (errN != nil && !errors.Is(errN, os.ErrNotExist)) || (errW != nil && !errors.Is(errW, os.ErrNotExist)) {
		return nil, "", fmt.Errorf("the keys of bridge %s: %w", id, errors.Join(errN, errW))
	}
	return k.make(id)
}

// make makes both keys of the bridge (and replaces old ones).
func (k *bridgeKeys) make(id string) ([]byte, string, error) {
	nebPub, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, "", err
	}
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	if err := k.write(id, wgbridge.WGKeyExt, []byte(base64.StdEncoding.EncodeToString(sk.Bytes())+"\n")); err != nil {
		return nil, "", err
	}
	if err := k.write(id, wgbridge.NebKeyExt, pki.MarshalNebulaPrivateKeyPEM(nebPriv)); err != nil {
		return nil, "", err
	}
	return nebPub, base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
}

// bridgeAPI are the calls of the bridge step (a fake in the tests).
type bridgeAPI interface {
	RecordKeys(ctx context.Context, keys *signv1.Signed) error
	Renew(ctx context.Context, bridgeID string) ([]byte, error)
	ReportContacts(ctx context.Context, bridgeID string, contacts []*apiv1.WireGuardContact) error
}

type clientBridgeAPI struct{ c *client }

func (b clientBridgeAPI) RecordKeys(ctx context.Context, keys *signv1.Signed) error {
	return b.c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(&apiv1.RecordWireGuardBridgeKeysRequest{Keys: keys}))
		return err
	})
}

func (b clientBridgeAPI) Renew(ctx context.Context, bridgeID string) ([]byte, error) {
	var out []byte
	err := b.c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		resp, err := s.RenewWireGuardBridge(ctx, connect.NewRequest(&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridgeID}))
		if err == nil {
			out = resp.Msg.GetCert()
		}
		return err
	})
	return out, err
}

func (b clientBridgeAPI) ReportContacts(ctx context.Context, bridgeID string, cs []*apiv1.WireGuardContact) error {
	return b.c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.ReportWireGuardContacts(ctx, connect.NewRequest(&apiv1.ReportWireGuardContactsRequest{
			BridgeId: bridgeID, Contacts: cs}))
		return err
	})
}

// contactEvery: the agent reports a peer again only when its handshake is newer by this time (the node records a
// contact newer by 4 minutes; WireGuard makes a handshake each 2 minutes while the peer sends).
const contactEvery = 5 * time.Minute

// statusFresh: a status file older than this is of a bridge that does not run (the bridge writes it each 30 s).
const statusFresh = 2 * time.Minute

// bridgeContacts reports the last handshakes of the peers of a bridge from its status file (plan 58 §6): only the
// peers of the bridge in the bundle, only a fresh file. A node without the RPC (an older release) is not an error.
func (a *Agent) bridgeContacts(ctx context.Context, api bridgeAPI, br *apiv1.WireGuardBridgeConfig) error {
	dir := a.opt.WGBridgeStatusDir
	if dir == "" {
		dir = wgbridge.StatusDir
	}
	st, err := wgbridge.ReadStatus(dir, br.GetBridgeId())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("the status of bridge %s: %w", br.GetBridgeId(), err)
	}
	now := a.opt.Now()
	if now.Sub(time.UnixMilli(st.TimeMs)).Abs() > statusFresh {
		return nil
	}
	peers := map[string]bool{}
	for _, p := range br.GetPeers() {
		peers[p.GetId()] = true
	}
	var out []*apiv1.WireGuardContact
	for _, p := range st.Peers {
		if !peers[p.ID] || p.HandshakeMs <= 0 {
			continue
		}
		peers[p.ID] = false // once
		if last, ok := a.bridgeSent.Load(p.ID); ok && p.HandshakeMs-last.(int64) < contactEvery.Milliseconds() {
			continue
		}
		out = append(out, &apiv1.WireGuardContact{PeerId: p.ID, HandshakeMs: min(p.HandshakeMs, now.UnixMilli())})
	}
	if len(out) == 0 {
		return nil
	}
	if err := api.ReportContacts(ctx, br.GetBridgeId(), out); connect.CodeOf(err) == connect.CodeUnimplemented {
		return nil
	} else if err != nil {
		return fmt.Errorf("the contacts of bridge %s: %w", br.GetBridgeId(), err)
	}
	for _, c := range out {
		a.bridgeSent.Store(c.GetPeerId(), c.GetHandshakeMs())
	}
	return nil
}

// bridgeStep keeps the keys and the certificates of the bridges of this host (a part of Step). A new key is recorded
// first; the certificate follows when the bundle has the recorded key. It writes a new generation when a certificate
// changed.
func (a *Agent) bridgeStep(ctx context.Context, api bridgeAPI) error {
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	k, err := a.bridgeKeys()
	if len(b.GetWireguardBridges()) == 0 {
		if err != nil {
			return nil // no bridge keys on this platform
		}
		return k.prune(a, nil)
	}
	if err != nil {
		return err
	}
	now := a.opt.Now()
	changed := false
	var errs []error
	for _, br := range b.GetWireguardBridges() {
		id := br.GetBridgeId()
		if !wgbridge.ValidID(id) {
			errs = append(errs, fmt.Errorf("bridge ID %q", id))
			continue
		}
		if err := a.bridgeContacts(ctx, api, br); err != nil {
			errs = append(errs, err)
		}
		neb, wg, err := k.publics(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !bytes.Equal(br.GetNebulaPubkey(), neb) || br.GetPublicKey() != wg {
			if err := a.recordBridgeKeys(ctx, api, id, neb, wg); err != nil {
				errs = append(errs, fmt.Errorf("record the keys of bridge %s: %w", id, err))
			} else {
				a.log.Info("the keys of a WireGuard bridge are recorded", "bridge", id, "name", br.GetName())
			}
			continue
		}
		cur := a.bridgeCert(id)
		if !due(cur, now, 0.25) && certKeyIs(cur, neb) {
			continue
		}
		pem, err := api.Renew(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("the certificate of bridge %s: %w", id, err))
			continue
		}
		if err := checkBridgeCert(pem, id, neb); err != nil {
			errs = append(errs, err)
			continue
		}
		a.bridgeCerts.Store(id, pem)
		changed = true
	}
	if changed {
		if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
			errs = append(errs, err)
		}
	}
	keep := map[string]bool{}
	for _, br := range b.GetWireguardBridges() {
		keep[br.GetBridgeId()] = true
	}
	if err := k.prune(a, keep); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// prune deletes the keys of the bridges that are not in keep (a bridge that was deleted or moved to another host):
// only the files of bridges (wgbridge.IDPrefix with a bridge key extension), not the keys of the device. A bridge that
// comes back gets new keys.
func (k *bridgeKeys) prune(a *Agent, keep map[string]bool) error {
	entries, err := os.ReadDir(k.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), wgbridge.SealedExt)
		id, ok := strings.CutSuffix(name, wgbridge.WGKeyExt)
		if !ok {
			id, ok = strings.CutSuffix(name, wgbridge.NebKeyExt)
		}
		if !ok || !wgbridge.ValidID(id) || keep[id] {
			continue
		}
		if err := os.Remove(filepath.Join(k.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		a.bridgeCerts.Delete(id)
		a.log.Info("the keys of a WireGuard bridge that this host does not have any more are deleted", "bridge", id)
	}
	return errors.Join(errs...)
}

// recordBridgeKeys signs the public keys of a bridge with the device key and sends them (purpose wireguard-bridge).
func (a *Agent) recordBridgeKeys(ctx context.Context, api bridgeAPI, id string, neb []byte, wg string) error {
	a.mu.RLock()
	network := ""
	if a.chain != nil {
		network = a.chain.Current().GetNetworkId()
	}
	device := a.state.DeviceID
	a.mu.RUnlock()
	signed, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: network, BridgeId: id, DeviceId: device, NebulaPubkey: neb, WireguardPubkey: wg,
		TimeMs: a.opt.Now().UnixMilli()}, a.signer())
	if err != nil {
		return err
	}
	return api.RecordKeys(ctx, signed)
}

// bridgeCert returns the certificate of the identity of a bridge: the new one of this run, else the one of the
// current generation.
func (a *Agent) bridgeCert(id string) []byte {
	if v, ok := a.bridgeCerts.Load(id); ok {
		return v.([]byte)
	}
	b, _ := a.gens.Read(id + wgbridge.CertExt)
	return b
}

// certKeyIs reports whether the certificate has the public key neb.
func certKeyIs(pemBytes, neb []byte) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err == nil && bytes.Equal(c.PublicKey(), neb)
}

// checkBridgeCert checks a new certificate of a bridge identity: its name is the bridge ID, and it has the key of the
// bridge.
func checkBridgeCert(pemBytes []byte, id string, neb []byte) error {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	switch {
	case err != nil:
		return fmt.Errorf("the certificate of bridge %s: %w", id, err)
	case c.Name() != id:
		return fmt.Errorf("the certificate of bridge %s has the name %q", id, c.Name())
	case !bytes.Equal(c.PublicKey(), neb):
		return fmt.Errorf("the certificate of bridge %s has another key", id)
	}
	return nil
}

// bridgeFiles returns the files of the bridges for a generation (plan 58 §9): for each bridge with its recorded keys
// and a certificate, the bridge file, the Nebula configuration of the identity and its certificate. A bridge without
// them is not in the generation (its process does not start or stops).
func (a *Agent) bridgeFiles(b *apiv1.ConfigBundle) map[string][]byte {
	out := map[string][]byte{}
	if len(b.GetWireguardBridges()) == 0 {
		return out
	}
	k, err := a.bridgeKeys()
	if err != nil {
		a.log.Warn("the WireGuard bridges of this host", "error", err)
		return out
	}
	for _, br := range b.GetWireguardBridges() {
		id := br.GetBridgeId()
		if _, err := wgbridge.Parse(br); err != nil {
			a.log.Warn("a WireGuard bridge of the bundle is refused", "bridge", id, "error", err)
			continue
		}
		crt := a.bridgeCert(id)
		neb, wg, err := k.publics(id)
		if err != nil || len(crt) == 0 || !bytes.Equal(br.GetNebulaPubkey(), neb) || br.GetPublicKey() != wg ||
			!certKeyIs(crt, neb) {
			continue
		}
		cfg, err := nebulacfg.Parse(br.GetNebulaConfig())
		if err != nil {
			continue // Parse checked it
		}
		clean, err := cfg.Marshal()
		if err != nil {
			continue
		}
		yml, err := generation.Complete(clean, generation.Local{CA: a.gens.CurrentPath("ca.crt"),
			Cert: a.gens.CurrentPath(id + wgbridge.CertExt), Key: k.path(id, wgbridge.NebKeyExt),
			TunDev: wgbridge.NebulaDev, LogLevel: a.opt.LogLevel})
		if err != nil {
			a.log.Warn("the Nebula configuration of a WireGuard bridge", "bridge", id, "error", err)
			continue
		}
		raw, err := proto.Marshal(br)
		if err != nil {
			continue
		}
		out[id+wgbridge.BridgeExt], out[id+wgbridge.NebulaExt], out[id+wgbridge.CertExt] = raw, yml, crt
	}
	return out
}

package agent

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/wgbridge"
)

// The WireGuard bridges that this device hosts (plan 58 §9): the agent makes the keys of each bridge (a Nebula key for
// the bridge identity and the WireGuard key), records them with a statement signed by the device key, gets the
// certificate of the identity, and writes the files of the bridge into the generation. The unit magrathea-wgbridge
// runs the bridges (package wgbridge/runner).

// errNoBridgeKeys: this platform has no WireGuard bridges (only Linux with the key files of the agent).
var errNoBridgeKeys = errors.New("this device can not host a WireGuard bridge (only Linux)")

// bridgeKeys returns the keys of the bridges in the key directory of the device: encrypted with the wrapping key
// nebula-key when the device keys are encrypted (ADR-0062), else plain files.
func (a *Agent) bridgeKeys() (*wgbridge.Keys, error) {
	switch k := a.opt.Keys.(type) {
	case SealedKeys:
		ks, err := keystore.New(k.Dir, k.Nebula)
		if err != nil {
			return nil, err
		}
		return &wgbridge.Keys{Dir: k.Dir, Store: ks}, nil
	case FileKeys:
		return &wgbridge.Keys{Dir: k.Dir}, nil
	}
	return nil, errNoBridgeKeys
}

// bridgeAPI are the calls of the bridge step to a server node (a fake in the tests).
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

// hostAPI is the wgbridge.HostAPI of the agent: the statement is signed with the device key (purpose
// wireguard-bridge); a node without the RPC of the contacts (an older release) is not an error.
type hostAPI struct {
	a   *Agent
	api bridgeAPI
}

func (h hostAPI) RecordKeys(ctx context.Context, id string, neb []byte, wg string) error {
	a := h.a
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
	return h.api.RecordKeys(ctx, signed)
}

func (h hostAPI) Renew(ctx context.Context, id string) ([]byte, error) { return h.api.Renew(ctx, id) }

func (h hostAPI) ReportContacts(ctx context.Context, id string, cs []*apiv1.WireGuardContact) error {
	if err := h.api.ReportContacts(ctx, id, cs); connect.CodeOf(err) != connect.CodeUnimplemented {
		return err
	}
	return nil
}

// bridgeStep keeps the keys, the certificates and the contacts of the bridges of this host (a part of Step;
// wgbridge.Step). It writes a new generation when a certificate changed.
func (a *Agent) bridgeStep(ctx context.Context, api bridgeAPI) error {
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	k, err := a.bridgeKeys()
	if err != nil {
		if len(b.GetWireguardBridges()) == 0 {
			return nil // no bridge keys on this platform
		}
		return err
	}
	dir := a.opt.WGBridgeStatusDir
	if dir == "" {
		dir = wgbridge.StatusDir
	}
	changed, err := wgbridge.Step(ctx, wgbridge.StepOptions{Bundle: b, Keys: k, API: hostAPI{a, api},
		Now: a.opt.Now(), StatusDir: dir, Cert: a.bridgeCert,
		SetCert: func(id string, pem []byte) {
			if pem == nil {
				a.bridgeCerts.Delete(id)
			} else {
				a.bridgeCerts.Store(id, pem)
			}
		},
		Sent: func(peer string) (int64, bool) {
			v, ok := a.bridgeSent.Load(peer)
			if !ok {
				return 0, false
			}
			return v.(int64), true
		},
		SetSent: func(peer string, ms int64) { a.bridgeSent.Store(peer, ms) },
		Log:     a.log.Info})
	if changed {
		if _, werr := a.writeGeneration(b, a.currentCerts()); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	return err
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

// bridgeFiles returns the files of the bridges for a generation (wgbridge.Files).
func (a *Agent) bridgeFiles(b *apiv1.ConfigBundle) map[string][]byte {
	if len(b.GetWireguardBridges()) == 0 {
		return map[string][]byte{}
	}
	k, err := a.bridgeKeys()
	if err != nil {
		a.log.Warn("the WireGuard bridges of this host", "error", err)
		return map[string][]byte{}
	}
	return wgbridge.Files(b, wgbridge.FileOptions{Keys: k, Cert: a.bridgeCert, CAPath: a.gens.CurrentPath("ca.crt"),
		CertPath: func(id string) string { return a.gens.CurrentPath(id + wgbridge.CertExt) },
		LogLevel: a.opt.LogLevel,
		Warn:     func(id string, err error) { a.log.Warn("a WireGuard bridge", "bridge", id, "error", err) }})
}

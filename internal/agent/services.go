package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/idstatement"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// The services of this device (plan 61 §5, ADR-0093): the agent makes the Nebula key of each service identity in its
// bundle, records it with a statement signed by the device key, gets the certificate of the identity, and writes the
// files of the service into the generation. The unit magrathea-services runs the proxies (magrathea services
// supervise).

// errNoServiceKeys: this device can not keep the keys of services (the device keys are encrypted, and the unit has no
// credential services-key; or a platform without the files of the agent).
var errNoServiceKeys = errors.New("this device can not host services (no credential " + devservice.CredServicesKey + ")")

// servicesKey returns the wrapping key services-key of the credential directory of the unit (nil: none).
func servicesKey(credDir string) ([]byte, error) {
	if credDir == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(credDir, devservice.CredServicesKey))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("agent: the credential " + devservice.CredServicesKey + " does not have 32 bytes")
	}
	return b, nil
}

// serviceKeys returns the keys of the service identities: encrypted with services-key (R-06 of plan 61: not with the
// wrapping keys of the device keys) when the device keys are encrypted, else plain files.
func (a *Agent) serviceKeys() (*devservice.Keys, error) {
	dir := filepath.Join(a.opt.Dir, devservice.KeysDir)
	switch a.opt.Keys.(type) {
	case SealedKeys:
		if a.opt.ServicesKey == nil {
			return nil, errNoServiceKeys
		}
		ks, err := keystore.New(dir, a.opt.ServicesKey)
		if err != nil {
			return nil, err
		}
		return &devservice.Keys{Dir: dir, Store: ks}, nil
	case FileKeys:
		return &devservice.Keys{Dir: dir}, nil
	}
	return nil, errNoServiceKeys
}

// serviceAPI are the calls of the service step to a server node (a fake in the tests).
type serviceAPI interface {
	RecordKeys(ctx context.Context, keys *signv1.Signed) error
	Renew(ctx context.Context, identityID string, early bool) (pem []byte, statement *signv1.Signed, err error)
}

type clientServiceAPI struct{ c *client }

func (s clientServiceAPI) RecordKeys(ctx context.Context, keys *signv1.Signed) error {
	return s.c.agentCall(ctx, func(ctx context.Context, c apiv1connect.AgentServiceClient) error {
		_, err := c.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: keys}))
		return err
	})
}

// Renew: an early renewal is only for the statement (plan 71 §4). It starts at the next server node each time: the
// node that answers first can be the one that gives no valid statement.
func (s clientServiceAPI) Renew(ctx context.Context, identityID string, early bool) ([]byte, *signv1.Signed, error) {
	var out *apiv1.RenewServiceResponse
	if early {
		ctx = context.WithValue(ctx, startNodeKey{}, int(s.c.a.earlyNode.Add(1)))
	}
	err := s.c.agentCall(ctx, func(ctx context.Context, c apiv1connect.AgentServiceClient) error {
		resp, err := c.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identityID}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out.GetCert(), out.GetServiceidKey(), err
}

// serviceHostAPI is the devservice.HostAPI of the agent: the statement is signed with the device key (purpose
// service-keys).
type serviceHostAPI struct {
	a   *Agent
	api serviceAPI
}

// RecordKeys records the keys of an identity: ServiceKeys version 2 only with a signing key (plan 71 §3); version 1 has
// none, and it removes a recorded one.
func (h serviceHostAPI) RecordKeys(ctx context.Context, id string, neb, signing []byte) error {
	a := h.a
	a.mu.RLock()
	network := ""
	if a.chain != nil {
		network = a.chain.Current().GetNetworkId()
	}
	device := a.state.DeviceID
	a.mu.RUnlock()
	k := &signv1.ServiceKeys{Version: 1, NetworkId: network, IdentityId: id, DeviceId: device, NebulaPubkey: neb,
		TimeMs: a.opt.Now().UnixMilli()}
	if len(signing) > 0 {
		k.Version, k.SigningPubkey = 2, signing
	}
	signed, err := sign.SignMessage(sign.PurposeServiceKeys, k, a.signer())
	if err != nil {
		return err
	}
	return h.api.RecordKeys(ctx, signed)
}

func (h serviceHostAPI) Renew(ctx context.Context, id string, early bool) ([]byte, []byte, error) {
	pem, st, err := h.api.Renew(ctx, id, early)
	if err != nil || st == nil {
		return pem, nil, err
	}
	raw, err := proto.Marshal(st)
	return pem, raw, err
}

// serviceStatement returns the statement of the signing key of a service when it is valid now (plan 71 §4): a node of
// the newest manifest signed it for the own network, identity, keys and field service, and it did not end. The newest
// one of this run, else the one of the current generation (after a start). nil: none.
func (a *Agent) serviceStatement(k *devservice.Keys, s *apiv1.ServiceConfig) []byte {
	id := s.GetIdentityId()
	var raw []byte
	if v, ok := a.serviceStatements.Load(id); ok {
		raw = v.([]byte)
	} else {
		raw, _ = a.gens.Read(id + devservice.StatementExt)
	}
	a.mu.RLock()
	chain := a.chain
	var cur *signv1.Manifest
	if chain != nil {
		cur = chain.Current()
	}
	a.mu.RUnlock()
	if len(raw) == 0 || cur == nil || !devservice.SignedPossible(s) {
		return nil
	}
	neb, err := k.Public(id)
	if err != nil {
		return nil
	}
	key, err := k.Signing(id)
	if err != nil {
		return nil
	}
	end, err := idstatement.Check(raw, cur, idstatement.Want{Nebula: neb, Signing: key.Public().(ed25519.PublicKey),
		Service: s.GetSignedService(), Publication: id})
	if err != nil || !a.opt.Now().Before(end) {
		return nil
	}
	return raw
}

// statementsChanged reports whether the generation has another statement than the valid one of a service: a new one, or
// one that ended or that a new manifest ended (hasSigned nil: the backends do not read, no change).
func (a *Agent) statementsChanged(k *devservice.Keys, b *apiv1.ConfigBundle,
	hasSigned func(*apiv1.ServiceConfig) bool) bool {
	if hasSigned == nil {
		return false
	}
	for _, s := range b.GetServices() {
		if _, err := a.gens.Read(s.GetIdentityId() + devservice.RunExt); err != nil || !devservice.ValidID(s.GetIdentityId()) {
			continue
		}
		have, _ := a.gens.Read(s.GetIdentityId() + devservice.StatementExt)
		var want []byte
		if hasSigned(s) {
			want = a.serviceStatement(k, s)
		}
		if !bytes.Equal(have, want) {
			return true
		}
	}
	return false
}

// serviceStep keeps the keys and the certificates of the service identities of this host (a part of Step;
// devservice.Step). It writes a new generation when a certificate changed.
func (a *Agent) serviceStep(ctx context.Context, api serviceAPI) error {
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	k, err := a.serviceKeys()
	if err != nil {
		if len(b.GetServices()) == 0 {
			return nil
		}
		return err
	}
	a.mu.RLock()
	var version uint64
	if a.chain != nil {
		version = a.chain.Current().GetVersion()
	}
	a.mu.RUnlock()
	var hasSigned func(*apiv1.ServiceConfig) bool // nil: the backends do not read
	if backends, err := devservice.ReadBackends(filepath.Join(a.opt.Dir, devservice.BackendsFile)); err == nil {
		hasSigned = backends.HasSigned
	}
	now := a.opt.Now()
	changed, err := devservice.Step(ctx, devservice.StepOptions{Bundle: b, Keys: k, API: serviceHostAPI{a, api},
		HasSigned: hasSigned, Early: &a.serviceEarly, Manifest: version,
		HostDue:      due(a.currentCerts().operational, now, 0.25),
		Statement:    func(s *apiv1.ServiceConfig) bool { return len(a.serviceStatement(k, s)) > 0 },
		SetStatement: func(id string, raw []byte) { a.serviceStatements.Store(id, raw) },
		Now:          now, Cert: a.serviceCert,
		SetCert: func(id string, pem []byte) {
			if pem == nil {
				a.serviceCerts.Delete(id)
			} else {
				a.serviceCerts.Store(id, pem)
			}
		},
		Recorded: func(id string) []byte {
			v, _ := a.serviceKeysSent.Load(id)
			b, _ := v.([]byte)
			return b
		},
		SetRecorded: func(id string, neb []byte) {
			if neb == nil {
				a.serviceKeysSent.Delete(id)
			} else {
				a.serviceKeysSent.Store(id, neb)
			}
		},
		Log:         a.log.Info})
	if changed || a.statementsChanged(k, b, hasSigned) {
		if _, werr := a.writeGeneration(b, a.currentCerts()); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	return err
}

// serviceCert returns the certificate of a service identity: the new one of this run, else the one of the current
// generation.
func (a *Agent) serviceCert(id string) []byte {
	if v, ok := a.serviceCerts.Load(id); ok {
		return v.([]byte)
	}
	b, _ := a.gens.Read(id + devservice.CertExt)
	return b
}

// serviceFiles returns the files of the services for a generation (devservice.Files) with the local backends.
func (a *Agent) serviceFiles(b *apiv1.ConfigBundle) map[string][]byte {
	if len(b.GetServices()) == 0 {
		return map[string][]byte{}
	}
	k, err := a.serviceKeys()
	if err != nil {
		a.log.Warn("the services of this host", "error", err)
		return map[string][]byte{}
	}
	backends, err := devservice.ReadBackends(filepath.Join(a.opt.Dir, devservice.BackendsFile))
	if err != nil {
		a.log.Warn("the local backends of the services", "error", err)
		backends = devservice.Backends{}
	}
	a.mu.RLock()
	var network string
	if a.state != nil {
		network = a.state.Fingerprint
	}
	a.mu.RUnlock()
	return devservice.Files(b, devservice.FileOptions{Keys: k, Cert: a.serviceCert, Backends: backends,
		Network:   network,
		Statement: func(s *apiv1.ServiceConfig) []byte { return a.serviceStatement(k, s) },
		Warn:      func(id string, err error) { a.log.Warn("a service of this host", "identity", id, "error", err) }})
}

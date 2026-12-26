package servernode

// The WireGuard bridges of a server node (plan 58 §9, question 491): the same host part as on a device
// (wgbridge.Step, wgbridge.Files), with the server of this node as the API. The keys are files in <dir>/keys (0640),
// encrypted with the wrapping key nebula-key as the Nebula key of the node (ADR-0100); the unit
// magrathea-server-wgbridge loads the same credential and runs the bridges.

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/wgbridge"
)

// nodeBridgeAPI is the wgbridge.HostAPI of a server node: its own server.
type nodeBridgeAPI struct{ srv *server.Server }

func (a nodeBridgeAPI) RecordKeys(ctx context.Context, id string, neb []byte, wg string) error {
	return a.srv.NodeBridgeKeys(ctx, id, neb, wg)
}

func (a nodeBridgeAPI) Renew(ctx context.Context, id string) ([]byte, error) {
	return a.srv.NodeBridgeCertificate(ctx, id)
}

func (a nodeBridgeAPI) ReportContacts(ctx context.Context, id string, cs []*apiv1.WireGuardContact) error {
	return a.srv.NodeBridgeContacts(ctx, id, cs)
}

// nodeBridges is the memory of the bridges of the node: the new certificates and the reported contacts.
type nodeBridges struct {
	certs, sent sync.Map
	statusDir   string // "": wgbridge.ServerStatusDir
}

func (rt *runtime) bridgeKeys() *wgbridge.Keys {
	if rt.files == nil {
		return &wgbridge.Keys{Dir: filepath.Join(rt.dir, "keys")}
	}
	return rt.files.bridgeKeys()
}

// bridgeCert returns the certificate of the identity of a bridge: the new one of this run, else the one of the
// current generation.
func (rt *runtime) bridgeCert(id string) []byte {
	if v, ok := rt.bridges.certs.Load(id); ok {
		return v.([]byte)
	}
	b, _ := rt.gens.Read(id + wgbridge.CertExt)
	return b
}

// bridgeStep keeps the keys, the certificates and the contacts of the bridges of this node; changed: a new
// generation is necessary.
func (rt *runtime) bridgeStep(ctx context.Context, b *apiv1.ConfigBundle) (bool, error) {
	dir := rt.bridges.statusDir
	if dir == "" {
		dir = wgbridge.ServerStatusDir
	}
	return wgbridge.Step(ctx, wgbridge.StepOptions{Bundle: b, Keys: rt.bridgeKeys(), API: nodeBridgeAPI{rt.srv},
		Now: time.Now(), StatusDir: dir, Cert: rt.bridgeCert,
		SetCert: func(id string, pem []byte) {
			if pem == nil {
				rt.bridges.certs.Delete(id)
			} else {
				rt.bridges.certs.Store(id, pem)
			}
		},
		Sent: func(peer string) (int64, bool) {
			v, ok := rt.bridges.sent.Load(peer)
			if !ok {
				return 0, false
			}
			return v.(int64), true
		},
		SetSent: func(peer string, ms int64) { rt.bridges.sent.Store(peer, ms) },
		Log:     rt.log.Info})
}

// bridgeFiles returns the files of the bridges of the node for its generation.
func (rt *runtime) bridgeFiles(b *apiv1.ConfigBundle) map[string][]byte {
	return wgbridge.Files(b, wgbridge.FileOptions{Keys: rt.bridgeKeys(), Cert: rt.bridgeCert,
		CAPath:   rt.gens.CurrentPath("ca.crt"),
		CertPath: func(id string) string { return rt.gens.CurrentPath(id + wgbridge.CertExt) },
		LogLevel: rt.cfg.LogLevel,
		Warn:     func(id string, err error) { rt.log.Warn("a WireGuard bridge", "bridge", id, "error", err) }})
}

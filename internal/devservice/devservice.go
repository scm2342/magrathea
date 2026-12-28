// Package devservice has the host part of the services of a device (plan 61 §5, §8, ADR-0093): the Nebula key of each
// service identity, the check of its certificate, the files of the services in the generation, and the local
// backends. The agent of the host uses it; the unit magrathea-services runs the proxies (magrathea services
// supervise).
package devservice

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula/cert"
)

const (
	// CredServicesKey is the name of the credential of the wrapping key of the service keys (R-06 of plan 61): the
	// agent and the unit magrathea-services load it; Nebula of the host does not, and the agent key does not open
	// the service keys.
	CredServicesKey = "services-key"
	// KeysDir is the folder of the service keys in the data folder of the agent.
	KeysDir = "services"
	// RunExt is the file of a service in the generation (a RunFile in JSON); CertExt its certificate.
	RunExt  = ".svc"
	CertExt = ".svc.crt"
	// KeyExt is the Nebula key of an identity in KeysDir; SealedExt is added when it is encrypted.
	KeyExt    = ".key"
	SealedExt = ".enc"
	// SignExt is the signing key of an identity in KeysDir (plan 71 §3): Ed25519, only for the purpose serviceid.
	// StatementExt is its statement ServiceIdKey (a serialized Signed) in the generation.
	SignExt      = ".sign"
	StatementExt = ".svc.stmt"
	// BackendsFile is the file of the local backends in the data folder of the agent (magrathea services backend).
	BackendsFile = "service-backends.json"
)

// ValidID reports whether id is the ID of a service identity (also a safe file name).
func ValidID(id string) bool { return ids.Valid(ids.ServiceIdentity, id) }

// Keys are the Nebula keys of the service identities of the host: encrypted with the wrapping key services-key when
// Store is set, else plain files (0640: the group of the unit magrathea-services).
type Keys struct {
	Dir   string
	Store *keystore.Store // nil: plain files
}

func (k *Keys) name(id string) string {
	if k.Store != nil {
		return id + KeyExt + SealedExt
	}
	return id + KeyExt
}

// Path is the path of the key of an identity.
func (k *Keys) Path(id string) string { return filepath.Join(k.Dir, k.name(id)) }

// Read returns the key of an identity (PEM).
func (k *Keys) Read(id string) ([]byte, error) {
	if k.Store != nil {
		return k.Store.Read(k.name(id))
	}
	return os.ReadFile(k.Path(id))
}

func (k *Keys) write(id string, b []byte) error {
	if err := os.MkdirAll(k.Dir, 0o750); err != nil {
		return err
	}
	if k.Store != nil {
		return k.Store.WriteMode(k.name(id), b, 0o640)
	}
	return generation.WriteFileAtomic(k.Path(id), b, 0o640)
}

// Public returns the public key of an identity. Without a key, it makes a new one.
func (k *Keys) Public(id string) ([]byte, error) {
	pub, _, err := k.public(id)
	return pub, err
}

// public is Public; made: the key is new.
func (k *Keys) public(id string) ([]byte, bool, error) {
	b, err := k.Read(id)
	if errors.Is(err, fs.ErrNotExist) {
		pub, err := k.make(id)
		return pub, true, err
	} else if err != nil {
		return nil, false, fmt.Errorf("the key of service identity %s: %w", id, err)
	}
	pub, err := nebulaPublic(b)
	if err != nil {
		return nil, false, fmt.Errorf("the key of service identity %s: %w", id, err)
	}
	return pub, false, nil
}

// make makes a new Nebula key. The signing key of the identity ends with the old one (plan 71 §3).
func (k *Keys) make(id string) ([]byte, error) {
	if err := os.Remove(filepath.Join(k.Dir, k.signName(id))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	pub, priv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, err
	}
	if err := k.write(id, pki.MarshalNebulaPrivateKeyPEM(priv)); err != nil {
		return nil, err
	}
	return pub, nil
}

// KeysGrace is the time that a host keeps the key of an identity that left its bundle: the identity comes back after
// a short gap (the host suspended, the gate off and on) with the same key and needs no new record.
const KeysGrace = 30 * 24 * time.Hour

// absentExt is the file of an identity that left the bundle: the time of the first step without it (Unix ms).
const absentExt = ".absent"

// Prune deletes the keys of the identities that are not in keep for KeysGrace and returns their IDs.
func (k *Keys) Prune(keep map[string]bool, now time.Time) ([]string, error) {
	entries, err := os.ReadDir(k.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	files := map[string][]string{}
	for _, e := range entries {
		id, ok := strings.CutSuffix(strings.TrimSuffix(e.Name(), SealedExt), KeyExt)
		if !ok {
			id, ok = strings.CutSuffix(strings.TrimSuffix(e.Name(), SealedExt), SignExt)
		}
		if !ok {
			id, ok = strings.CutSuffix(e.Name(), absentExt)
		}
		if ok && ValidID(id) {
			files[id] = append(files[id], e.Name())
		}
	}
	var gone []string
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(files)) {
		marker := filepath.Join(k.Dir, id+absentExt)
		if keep[id] {
			if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		since := now
		if raw, err := os.ReadFile(marker); err == nil {
			if ms, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil {
				since = time.UnixMilli(ms)
			}
		} else if err := os.WriteFile(marker, []byte(strconv.FormatInt(now.UnixMilli(), 10)+"\n"), 0o640); err != nil {
			errs = append(errs, err)
			continue
		}
		if now.Sub(since) < KeysGrace {
			continue
		}
		var failed bool
		for _, f := range files[id] {
			if err := os.Remove(filepath.Join(k.Dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
				failed = true
			}
		}
		if !failed {
			_ = os.Remove(marker)
			gone = append(gone, id)
		}
	}
	return gone, errors.Join(errs...)
}

// nebulaPublic returns the public key of a Nebula private key (PEM).
func nebulaPublic(b []byte) ([]byte, error) {
	priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(b)
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

// The states of a service on its host (State).
const (
	StateKey         = "key"         // the key of the service waits for its record
	StateCertificate = "certificate" // the certificate waits
	StateReady       = "ready"       // the proxy can run
)

// State returns the state of a service of the bundle on its host, from its key (no new key) and its certificate.
func State(s *apiv1.ServiceConfig, k *Keys, cert []byte) string {
	b, err := k.Read(s.GetIdentityId())
	if err != nil {
		return StateKey
	}
	neb, err := nebulaPublic(b)
	switch {
	case err != nil || !bytes.Equal(s.GetNebulaPubkey(), neb):
		return StateKey
	case !certKeyIs(cert, neb):
		return StateCertificate
	}
	return StateReady
}

// WriteBackends writes the file of the local backends (0640).
func WriteBackends(path string, b Backends) error {
	for name, ports := range b {
		if len(ports) == 0 {
			delete(b, name)
		}
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(path, append(raw, '\n'), 0o640)
}

// certKeyIs reports whether the certificate has the public key neb.
func certKeyIs(pemBytes, neb []byte) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err == nil && bytes.Equal(c.PublicKey(), neb)
}

// CheckCert checks a new certificate of a service identity: the name of the identity, and its key.
func CheckCert(pemBytes []byte, name string, neb []byte) error {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	switch {
	case err != nil:
		return fmt.Errorf("the certificate of service %s: %w", name, err)
	case c.Name() != name:
		return fmt.Errorf("the certificate of service %s has the name %q", name, c.Name())
	case !bytes.Equal(c.PublicKey(), neb):
		return fmt.Errorf("the certificate of service %s has another key", name)
	}
	return nil
}

// CheckBackend checks a local backend (plan 61 §8): an address in 127.0.0.0/8 or ::1, with a port, the same with the
// signed identity of the caller (signed:<address>, plan 71 §5), or a unix socket in the stored form unix:<uid>:<path>
// (plan 64 §4). The agent refuses each other address: a service of the device
// can not send the traffic of the overlay into the local network.
func CheckBackend(s string) error {
	if IsUnix(s) { // plan 64 §4: the stored form unix:<uid>:<path>
		_, err := ParseUnixBackend(s)
		return err
	}
	host, port, err := net.SplitHostPort(Address(s))
	if err != nil {
		return fmt.Errorf("backend %q: %w", s, err)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" || !a.Unmap().IsLoopback() || (a.Is6() && !a.Is4In6() && a != netip.IPv6Loopback()) {
		return fmt.Errorf("backend %q: only 127.0.0.0/8 or ::1", s)
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return fmt.Errorf("backend %q: the port must be 1 to 65535", s)
	}
	return nil
}

// DefaultBackend is the backend that a publish of this device writes for a port without a given backend: the same
// port on 127.0.0.1. A port of a service without a local backend (a service that an admin defined) has none: the
// proxy does not open it (S-432, SR-2026-12-19: an admin can not make a host send a local port to the overlay).
func DefaultBackend(port uint32) string {
	return net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(port), 10))
}

// Backends are the local backends of the services of the host: the name of the service → the port → the backend.
type Backends map[string]map[uint32]string

// ReadBackends reads the file of the local backends (none: empty). It ignores a backend that CheckBackend refuses.
func ReadBackends(path string) (Backends, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Backends{}, nil
	} else if err != nil {
		return nil, err
	}
	out := Backends{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, ports := range out {
		for p, be := range ports {
			if CheckBackend(be) != nil {
				delete(ports, p)
			}
		}
	}
	return out, nil
}

// Backend returns the local backend of a port of a service; ok is false when the host has none.
func (b Backends) Backend(service string, port uint32) (string, bool) {
	be, ok := b[service][port]
	return be, ok
}

// Port is one port of a service: the TCP port in the overlay and the local backend.
type Port struct {
	Port    uint16 `json:"port"`
	Backend string `json:"backend"`
}

// RunFile is the file of a service in the generation: what the unit magrathea-services needs to run its proxy. The
// key is not in it.
type RunFile struct {
	IdentityID   string `json:"identity_id"`
	Name         string `json:"name"`      // the name of the service
	CertName     string `json:"cert_name"` // the name in the certificate
	Ports        []Port `json:"ports"`
	NebulaConfig []byte `json:"nebula_config"` // the Nebula configuration of the identity (nebulacfg, without pki)
	EndMs        int64  `json:"end_ms,omitempty"`
	// SignedService is the field service of the signed identity (plan 71 §4): only when a port has a signed backend and
	// the server node permits it. The statement is in the file StatementExt when it is valid.
	SignedService string `json:"signed_service,omitempty"`
}

// ReadRunFile reads the file of a service and checks it.
func ReadRunFile(path string) (*RunFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &RunFile{}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !ValidID(r.IdentityID) || len(r.Ports) == 0 {
		return nil, fmt.Errorf("%s: no identity or no port", path)
	}
	for _, p := range r.Ports {
		if p.Port == 0 || CheckBackend(p.Backend) != nil {
			return nil, fmt.Errorf("%s: port %d, backend %q", path, p.Port, p.Backend)
		}
	}
	return r, nil
}

// FileOptions are the inputs of Files.
type FileOptions struct {
	Keys     *Keys
	Cert     func(id string) []byte // the current certificate of an identity
	Backends Backends
	Warn     func(id string, err error)
	Network  string // the fingerprint of the network (hex): the identity of the caller (plan 64 §5)
	// Statement gives the valid statement of the signing key of an identity (nil: none; plan 71 §4).
	Statement func(s *apiv1.ServiceConfig) []byte
}

// Files returns the files of the services for a generation: for each identity with its recorded key and a
// certificate, the run file and the certificate. A service without them is not in the generation (its proxy does
// not start, or stops).
func Files(b *apiv1.ConfigBundle, o FileOptions) map[string][]byte {
	out := map[string][]byte{}
	for _, s := range b.GetServices() {
		id := s.GetIdentityId()
		if !ValidID(id) {
			o.Warn(id, errors.New("a service of the bundle has an invalid identity ID"))
			continue
		}
		crt := o.Cert(id)
		// S-464: the step makes the key of a new identity (Step), not this function.
		if len(crt) == 0 || len(s.GetNebulaPubkey()) == 0 {
			continue
		}
		neb, err := o.Keys.Public(id)
		if err != nil || !bytes.Equal(s.GetNebulaPubkey(), neb) || !certKeyIs(crt, neb) {
			continue
		}
		cfg, err := nebulacfg.Parse(s.GetNebulaConfig())
		if err != nil {
			o.Warn(id, fmt.Errorf("the Nebula configuration: %w", err))
			continue
		}
		clean, err := cfg.Marshal()
		if err != nil {
			continue
		}
		r := RunFile{IdentityID: id, Name: s.GetName(), CertName: s.GetCertName(), NebulaConfig: clean,
			EndMs: s.GetEndMs()}
		for _, p := range s.GetPorts() {
			if p == 0 || p > 65535 {
				continue
			}
			be, ok := o.Backends.Backend(s.GetName(), p)
			if !ok {
				o.Warn(id, fmt.Errorf("port %d of %s has no local backend (magrathea services backend %s %d=<address>)",
					p, s.GetName(), s.GetName(), p))
				continue
			}
			r.Ports = append(r.Ports, Port{Port: uint16(p), Backend: be})
		}
		if len(r.Ports) == 0 {
			continue
		}
		if SignedPossible(s) && o.Backends.HasSigned(s) {
			r.SignedService = s.GetSignedService()
			if o.Statement != nil {
				if st := o.Statement(s); len(st) > 0 {
					out[id+StatementExt] = st
				}
			}
		}
		raw, err := json.Marshal(r)
		if err != nil {
			continue
		}
		out[id+RunExt], out[id+CertExt] = raw, crt
	}
	// Plan 64 §6: the table of the callers of each service in the generation (also without rows: the backend on a
	// unix socket then gets the kind unknown).
	running := map[string]bool{}
	for name := range out {
		if id, ok := strings.CutSuffix(name, RunExt); ok {
			running[id] = true
		}
	}
	if len(running) > 0 {
		if raw, err := json.Marshal(identityTables(b, o.Network, running)); err == nil {
			out[IdentitiesFile] = raw
		}
	}
	return out
}

// HostAPI are the calls of the step to a server node.
type HostAPI interface {
	// RecordKeys records the public key of an identity (the host signs the statement).
	// (signing: the signing key, nil: none; plan 71 §3).
	RecordKeys(ctx context.Context, identityID string, neb, signing []byte) error
	// Renew returns a new certificate of the identity (PEM) and the statement of its signing key (nil: none). early:
	// only for the statement (plan 71 §4): another server node than the last time.
	Renew(ctx context.Context, identityID string, early bool) (pem, statement []byte, err error)
}

// StepOptions are the inputs of Step.
type StepOptions struct {
	Bundle  *apiv1.ConfigBundle
	Keys    *Keys
	API     HostAPI
	Now     time.Time
	Cert    func(id string) []byte      // the current certificate of an identity
	SetCert func(id string, pem []byte) // a new certificate (nil: none)
	// Recorded returns the key of an identity that this run recorded and that the configuration did not have yet (nil:
	// none); SetRecorded sets it.
	Recorded    func(id string) []byte
	SetRecorded func(id string, neb []byte)
	Log         func(msg string, args ...any)
	// The signed identity (plan 71 §3, §4). HasSigned reports whether a port of the service has a signed backend (nil:
	// not known, the recorded key stays). Statement reports whether the statement of the identity is valid now;
	// SetStatement sets a new one. Early limits the calls that only the statement needs; HostDue: the own certificate
	// of the host needs a renewal (no early call then). Manifest is the version of the newest manifest.
	HasSigned    func(s *apiv1.ServiceConfig) bool
	Statement    func(s *apiv1.ServiceConfig) bool
	SetStatement func(id string, raw []byte)
	Early        *Early
	HostDue      bool
	Manifest     uint64
}

// Step keeps the keys and the certificates of the service identities of a host: a new key is recorded first; the
// certificate follows when the bundle has the recorded key (a renewal after 1/4 of its lifetime); the key of an
// identity that left the bundle is deleted after KeysGrace. When the state has no key for an identity, and no record of
// this run is on its way, the host makes a new key (R-07 of plan 61: the state ends the keys of the
// services after a new device key of the host; a person with the old device key could have the old service key).
// changed: a certificate changed (the host writes a new generation).
func Step(ctx context.Context, o StepOptions) (changed bool, err error) {
	var errs []error
	keep := map[string]bool{}
	early := o.Early.begin(earlyMark(o), o.Now, o.HostDue || o.HasSigned == nil)
	defer early.end(o.Now)
	for _, s := range o.Bundle.GetServices() {
		id := s.GetIdentityId()
		if !ValidID(id) {
			errs = append(errs, fmt.Errorf("service identity ID %q", id))
			continue
		}
		keep[id] = true
		neb, made, err := o.Keys.public(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(s.GetNebulaPubkey()) == 0 && !made && !bytes.Equal(o.Recorded(id), neb) {
			if neb, err = o.Keys.make(id); err != nil {
				errs = append(errs, fmt.Errorf("a new key of service %s: %w", s.GetCertName(), err))
				continue
			}
			o.Log("a new key of a service (the state has no key)", "identity", id, "name", s.GetCertName())
		}
		signing, err := signingKey(o, s)
		if err != nil {
			errs = append(errs, fmt.Errorf("the signing key of service %s: %w", s.GetCertName(), err))
			signing = nil
		}
		if bytes.Equal(s.GetNebulaPubkey(), neb) {
			// The configuration has the key: when the state has none later, it ended the key (S-611).
			o.SetRecorded(id, nil)
		} else {
			o.SetCert(id, nil) // a certificate of another key: blocked or of no use
			if err := o.API.RecordKeys(ctx, id, neb, signing); err != nil {
				errs = append(errs, fmt.Errorf("record the key of service %s: %w", s.GetCertName(), err))
			} else {
				o.SetRecorded(id, neb)
				o.Log("the key of a service is recorded", "identity", id, "name", s.GetCertName())
			}
			continue
		}
		if err == nil && !bytes.Equal(s.GetSigningPubkey(), signing) && early.allow() {
			// The certificate stays: the Nebula key is the same. The configuration then has the new key.
			if err := o.API.RecordKeys(ctx, id, neb, signing); err != nil {
				early.failed(err)
				errs = append(errs, fmt.Errorf("record the signing key of service %s: %w", s.GetCertName(), err))
			} else {
				o.Log("the signing key of a service is recorded", "identity", id, "name", s.GetCertName(),
					"removed", signing == nil)
			}
			continue
		}
		wants := signing != nil && SignedPossible(s) && bytes.Equal(s.GetSigningPubkey(), signing) // a statement
		onlyStatement := false
		if cur := o.Cert(id); !renewalDue(cur, o.Now) && certKeyIs(cur, neb) {
			if !wants || o.Statement(s) || !early.allow() {
				continue
			}
			onlyStatement = true
		}
		pem, statement, err := o.API.Renew(ctx, id, onlyStatement)
		if err != nil {
			if onlyStatement {
				early.failed(err)
			}
			errs = append(errs, fmt.Errorf("the certificate of service %s: %w", s.GetCertName(), err))
			continue
		}
		if err := CheckCert(pem, s.GetCertName(), neb); err != nil {
			errs = append(errs, err)
			continue
		}
		o.SetCert(id, pem)
		changed = true
		// As S-532: a renewal without a statement keeps the old one (the same keys) until its end.
		if len(statement) > 0 && wants {
			o.SetStatement(id, statement)
		}
		if onlyStatement && !o.Statement(s) {
			early.failed(nil)
			o.Log("no valid statement of the signing key of a service yet", "identity", id, "name", s.GetCertName())
		}
	}
	gone, err := o.Keys.Prune(keep, o.Now)
	for _, id := range gone {
		o.SetCert(id, nil)
		o.Log("the key of a service that this host does not have any more is deleted", "identity", id)
	}
	return changed, errors.Join(append(errs, err)...)
}

// renewalDue reports whether a certificate needs a renewal: none, not readable, or after 1/4 of its lifetime.
func renewalDue(pemBytes []byte, now time.Time) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err != nil || pki.RenewalDue(c, now, 0.25)
}

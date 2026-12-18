package wgbridge

// The host part of a bridge (plan 58 §9), the same for the agent of a device and for a server node: the keys of each
// bridge (a Nebula key for the bridge identity and the WireGuard key), the check of the certificate of the identity,
// the files of the bridges in the generation, and the contacts from the status files.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// Keys are the keys of the bridges in the key directory of the host: encrypted with the wrapping key nebula-key when
// Store is set (ADR-0062; the unit magrathea-wgbridge loads the same credential), else plain files (0640: the group
// magrathea of the bridge unit).
type Keys struct {
	Dir   string
	Store *keystore.Store // nil: plain files
}

// name is the file name of a key of a bridge (ext: WGKeyExt or NebKeyExt).
func (k *Keys) name(id, ext string) string {
	if k.Store != nil {
		return id + ext + SealedExt
	}
	return id + ext
}

// Path is the path of a key of a bridge (ext: WGKeyExt or NebKeyExt).
func (k *Keys) Path(id, ext string) string { return filepath.Join(k.Dir, k.name(id, ext)) }

func (k *Keys) read(id, ext string) ([]byte, error) {
	if k.Store != nil {
		return k.Store.Read(k.name(id, ext))
	}
	return os.ReadFile(k.Path(id, ext))
}

func (k *Keys) write(id, ext string, b []byte) error {
	if k.Store != nil {
		return k.Store.WriteMode(k.name(id, ext), b, 0o640)
	}
	return generation.WriteFileAtomic(k.Path(id, ext), b, 0o640)
}

// Publics returns the public keys of the bridge: the Nebula key (32 bytes) and the WireGuard key (base64). Without
// keys (or with only one of them), it makes both new keys.
func (k *Keys) Publics(id string) (neb []byte, wg string, err error) {
	nebPEM, errN := k.read(id, NebKeyExt)
	wgRaw, errW := k.read(id, WGKeyExt)
	if errN == nil && errW == nil {
		if neb, err = nebulaPublic(nebPEM); err != nil {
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
func (k *Keys) make(id string) ([]byte, string, error) {
	nebPub, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, "", err
	}
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	if err := k.write(id, WGKeyExt, []byte(base64.StdEncoding.EncodeToString(sk.Bytes())+"\n")); err != nil {
		return nil, "", err
	}
	if err := k.write(id, NebKeyExt, pki.MarshalNebulaPrivateKeyPEM(nebPriv)); err != nil {
		return nil, "", err
	}
	return nebPub, base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
}

// KeysGrace is the time that a host keeps the keys of a bridge that left its bundle (S-408): the bridge can come back
// (one node without the capability in the posture, `node routing off` and on, a short loss of the host rule), and
// then its peers keep their configuration.
const KeysGrace = 30 * 24 * time.Hour

// absentExt is the file of a bridge that left the bundle: the time of the first step without it (Unix ms).
const absentExt = ".absent"

// Prune deletes the keys of the bridges that are not in keep for KeysGrace (a bridge that was deleted or moved to
// another host) and returns their IDs: only the files of bridges (IDPrefix with a bridge key extension), not the keys
// of the host. A bridge that comes back in time keeps its keys; after the deletion it gets new keys.
func (k *Keys) Prune(keep map[string]bool, now time.Time) ([]string, error) {
	entries, err := os.ReadDir(k.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	files := map[string][]string{}
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), SealedExt)
		id, ok := strings.CutSuffix(name, WGKeyExt)
		if !ok {
			id, ok = strings.CutSuffix(name, NebKeyExt)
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

// CertKeyIs reports whether the certificate has the public key neb.
func CertKeyIs(pemBytes, neb []byte) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err == nil && bytes.Equal(c.PublicKey(), neb)
}

// CheckCert checks a new certificate of a bridge identity: its name is the bridge ID, and it has the key of the
// bridge.
func CheckCert(pemBytes []byte, id string, neb []byte) error {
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

// FileOptions are the inputs of Files.
type FileOptions struct {
	Keys     *Keys
	Cert     func(id string) []byte // the current certificate of the identity of a bridge
	CAPath   string                 // the CA bundle of the generation
	CertPath func(id string) string // the certificate of the identity in the generation
	LogLevel string
	Warn     func(id string, err error)
}

// Files returns the files of the bridges for a generation (plan 58 §9): for each bridge with its recorded keys and a
// certificate, the bridge file, the Nebula configuration of the identity and its certificate. A bridge without them
// is not in the generation (its process does not start or stops).
func Files(b *apiv1.ConfigBundle, o FileOptions) map[string][]byte {
	out := map[string][]byte{}
	for _, br := range b.GetWireguardBridges() {
		id := br.GetBridgeId()
		if _, err := Parse(br); err != nil {
			o.Warn(id, fmt.Errorf("a bridge of the bundle is refused: %w", err))
			continue
		}
		crt := o.Cert(id)
		neb, wg, err := o.Keys.Publics(id)
		if err != nil || len(crt) == 0 || !bytes.Equal(br.GetNebulaPubkey(), neb) || br.GetPublicKey() != wg ||
			!CertKeyIs(crt, neb) {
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
		yml, err := generation.Complete(clean, generation.Local{CA: o.CAPath, Cert: o.CertPath(id),
			Key: o.Keys.Path(id, NebKeyExt), TunDev: NebulaDev, LogLevel: o.LogLevel})
		if err != nil {
			o.Warn(id, fmt.Errorf("the Nebula configuration: %w", err))
			continue
		}
		raw, err := proto.Marshal(br)
		if err != nil {
			continue
		}
		out[id+BridgeExt], out[id+NebulaExt], out[id+CertExt] = raw, yml, crt
	}
	return out
}

// ContactEvery: a host reports a peer again only when its handshake is newer by this time (the node records a contact
// newer by 4 minutes; WireGuard makes a handshake each 2 minutes while the peer sends).
const ContactEvery = 5 * time.Minute

// statusFresh: a status file older than this is of a bridge that does not run (the bridge writes it each 30 s).
const statusFresh = 2 * time.Minute

// Contacts returns the last handshakes of the peers of a bridge from its status file in dir (plan 58 §6): only the
// peers of the bridge in the bundle, only a fresh file, and a peer only when its handshake is newer by ContactEvery
// than last(peer). No status file: none.
func Contacts(dir string, br *apiv1.WireGuardBridgeConfig, now time.Time,
	last func(peer string) (int64, bool)) ([]*apiv1.WireGuardContact, error) {
	st, err := ReadStatus(dir, br.GetBridgeId())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("the status of bridge %s: %w", br.GetBridgeId(), err)
	}
	if now.Sub(time.UnixMilli(st.TimeMs)).Abs() > statusFresh {
		return nil, nil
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
		if l, ok := last(p.ID); ok && p.HandshakeMs-l < ContactEvery.Milliseconds() {
			continue
		}
		out = append(out, &apiv1.WireGuardContact{PeerId: p.ID, HandshakeMs: min(p.HandshakeMs, now.UnixMilli())})
	}
	return out, nil
}

// HostAPI are the calls of the step of a host: the agent calls a server node; a server node calls its own server.
type HostAPI interface {
	// RecordKeys records the public keys of a bridge (the host signs the statement).
	RecordKeys(ctx context.Context, bridgeID string, neb []byte, wg string) error
	// Renew returns a new certificate of the identity of the bridge (PEM).
	Renew(ctx context.Context, bridgeID string) ([]byte, error)
	// ReportContacts reports the last handshakes of the peers of a bridge.
	ReportContacts(ctx context.Context, bridgeID string, contacts []*apiv1.WireGuardContact) error
}

// StepOptions are the inputs of Step.
type StepOptions struct {
	Bundle    *apiv1.ConfigBundle
	Keys      *Keys
	API       HostAPI
	Now       time.Time
	StatusDir string                      // the status files of the bridges
	Cert      func(id string) []byte      // the current certificate of the identity of a bridge
	SetCert   func(id string, pem []byte) // a new certificate (nil: the bridge is gone)
	Sent      func(peer string) (int64, bool)
	SetSent   func(peer string, ms int64)
	Log       func(msg string, args ...any) // information
}

// Step keeps the keys, the certificates and the contacts of the bridges of a host: a new key is recorded first; the
// certificate follows when the bundle has the recorded key (a renewal after 1/4 of its lifetime); the keys of a bridge
// that left the bundle are deleted after KeysGrace. changed: a certificate changed (the host writes a new generation).
func Step(ctx context.Context, o StepOptions) (changed bool, err error) {
	var errs []error
	keep := map[string]bool{}
	for _, br := range o.Bundle.GetWireguardBridges() {
		id := br.GetBridgeId()
		if !ValidID(id) {
			errs = append(errs, fmt.Errorf("bridge ID %q", id))
			continue
		}
		keep[id] = true
		if cs, err := Contacts(o.StatusDir, br, o.Now, o.Sent); err != nil {
			errs = append(errs, err)
		} else if len(cs) > 0 {
			if err := o.API.ReportContacts(ctx, id, cs); err != nil {
				errs = append(errs, fmt.Errorf("the contacts of bridge %s: %w", id, err))
			} else {
				for _, c := range cs {
					o.SetSent(c.GetPeerId(), c.GetHandshakeMs())
				}
			}
		}
		neb, wg, err := o.Keys.Publics(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if br.GetRekey() && bytes.Equal(br.GetNebulaPubkey(), neb) && br.GetPublicKey() == wg {
			// An admin asked for new keys, and the state has the current keys: new keys (once; the record follows).
			if neb, wg, err = o.Keys.make(id); err != nil {
				errs = append(errs, fmt.Errorf("new keys of bridge %s: %w", id, err))
				continue
			}
			o.Log("new keys of a WireGuard bridge (rekey)", "bridge", id, "name", br.GetName())
		}
		if !bytes.Equal(br.GetNebulaPubkey(), neb) || br.GetPublicKey() != wg {
			if err := o.API.RecordKeys(ctx, id, neb, wg); err != nil {
				errs = append(errs, fmt.Errorf("record the keys of bridge %s: %w", id, err))
			} else {
				o.Log("the keys of a WireGuard bridge are recorded", "bridge", id, "name", br.GetName())
			}
			continue
		}
		if cur := o.Cert(id); !renewalDue(cur, o.Now) && CertKeyIs(cur, neb) {
			continue
		}
		pem, err := o.API.Renew(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("the certificate of bridge %s: %w", id, err))
			continue
		}
		if err := CheckCert(pem, id, neb); err != nil {
			errs = append(errs, err)
			continue
		}
		o.SetCert(id, pem)
		changed = true
	}
	gone, err := o.Keys.Prune(keep, o.Now)
	for _, id := range gone {
		o.SetCert(id, nil)
		o.Log("the keys of a WireGuard bridge that this host does not have any more are deleted", "bridge", id)
	}
	return changed, errors.Join(append(errs, err)...)
}

// renewalDue reports whether a certificate needs a renewal: none, not readable, or after 1/4 of its lifetime.
func renewalDue(pemBytes []byte, now time.Time) bool {
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err != nil || pki.RenewalDue(c, now, 0.25)
}

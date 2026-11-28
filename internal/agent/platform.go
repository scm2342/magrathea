package agent

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
)

// The platform parts of the agent (plan 28): the keys and the Nebula data plane. On Linux, the keys are files and
// Nebula is the process magrathea-nebula with its control socket. On Android, the signing key is in the Keystore,
// the Nebula key is wrapped by a Keystore key, and Nebula runs in the same process (the package mobile).

// Nebula is the view of the agent on the Nebula data plane.
type Nebula interface {
	// Reload makes Nebula read the current generation.
	Reload() error
	// Hostmap returns the tunnels.
	Hostmap() ([]nebulactl.Tunnel, error)
	// CloseTunnel closes the tunnel to the overlay address and tells the peer.
	CloseTunnel(vpnAddr string) error
}

// ctlNebula is magrathea-nebula through its control socket.
type ctlNebula struct{ socket string }

func (n ctlNebula) Reload() error { return nebulactl.New(n.socket, 5*time.Second).Reload() }
func (n ctlNebula) Hostmap() ([]nebulactl.Tunnel, error) {
	return nebulactl.New(n.socket, 5*time.Second).Hostmap()
}
func (n ctlNebula) CloseTunnel(vpnAddr string) error {
	return nebulactl.New(n.socket, 5*time.Second).CloseTunnel(vpnAddr)
}

// Key slots: the current keys, and the new keys of a key rotation until the node accepted them.
const (
	SlotCurrent = ""
	SlotNext    = "next"
)

// Keys stores the keys of the device (plans/02): the Nebula key (X25519) and the signing key. The private keys
// never leave the device (plans/03).
type Keys interface {
	// Make makes new keys in the slot (it replaces keys that are there) and returns the Nebula public key and the
	// signer.
	Make(slot string) (nebulaPub []byte, signer sign.Signer, err error)
	// Signer returns the signer of the slot; an error that wraps os.ErrNotExist when the slot has no signing key.
	Signer(slot string) (sign.Signer, error)
	// NebulaPublic returns the Nebula public key of the slot.
	NebulaPublic(slot string) ([]byte, error)
	// NebulaPrivate returns the Nebula private key of the slot (PEM), for a Nebula in the same process.
	NebulaPrivate(slot string) ([]byte, error)
	// Complete reports whether the slot has both keys.
	Complete(slot string) bool
	// Promote makes the keys of SlotNext the current keys. A Promote that stopped completes when it runs again.
	Promote() error
	// Discard removes the keys of SlotNext.
	Discard() error
	// Created returns the time of the current keys, for a state file without it.
	Created() (time.Time, error)
}

// FileKeys are the keys as files in a directory (Linux): nebula.key (0640, magrathea-nebula reads it) and
// signing.key (Ed25519, PKCS#8 PEM, 0600); the keys of a rotation are in next/.
type FileKeys struct{ Dir string }

var _ Keys = FileKeys{}

func (k FileKeys) dir(slot string) string { return filepath.Join(k.Dir, slot) }

// Make writes a new Nebula key and a new signing key.
func (k FileKeys) Make(slot string) ([]byte, sign.Signer, error) {
	dir := k.dir(slot)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, nil, err
	}
	nebPub, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(dir, "signing.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(dir, "nebula.key"), pki.MarshalNebulaPrivateKeyPEM(nebPriv), 0o640); err != nil {
		return nil, nil, err
	}
	return nebPub, sign.NewEd25519Signer(priv), nil
}

// Signer reads signing.key of the slot.
func (k FileKeys) Signer(slot string) (sign.Signer, error) {
	path := filepath.Join(k.dir(slot), "signing.key")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s is not PEM", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not Ed25519", path)
	}
	return sign.NewEd25519Signer(priv), nil
}

// NebulaPrivate reads nebula.key of the slot.
func (k FileKeys) NebulaPrivate(slot string) ([]byte, error) {
	return os.ReadFile(filepath.Join(k.dir(slot), "nebula.key"))
}

// NebulaPublic reads nebula.key of the slot and returns its public key.
func (k FileKeys) NebulaPublic(slot string) ([]byte, error) {
	b, err := k.NebulaPrivate(slot)
	if err != nil {
		return nil, err
	}
	return NebulaPublicOf(b)
}

// NebulaPublicOf returns the public key of a Nebula private key (PEM).
func NebulaPublicOf(b []byte) ([]byte, error) {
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

// Complete reports whether both files of the slot exist.
func (k FileKeys) Complete(slot string) bool {
	for _, f := range []string{"nebula.key", "signing.key"} {
		if _, err := os.Stat(filepath.Join(k.dir(slot), f)); err != nil {
			return false
		}
	}
	return true
}

// Promote moves the files of next/ into the directory (a file that moved before is not an error).
func (k FileKeys) Promote() error {
	for _, f := range []string{"nebula.key", "signing.key"} {
		if err := os.Rename(filepath.Join(k.dir(SlotNext), f), filepath.Join(k.Dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Discard removes the files of next/ (also the epoch file of the agent there).
func (k FileKeys) Discard() error { return os.RemoveAll(k.dir(SlotNext)) }

// Created returns the modification time of signing.key.
func (k FileKeys) Created() (time.Time, error) {
	fi, err := os.Stat(filepath.Join(k.Dir, "signing.key"))
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
)

// Key rotation (plans/02, plans/16): the agent makes new keys in keys/next/ (with the file "epoch"), sends the
// rotation signed by the old and the new signing key, and then moves the new keys into keys/. If the answer is
// lost, the next step first tries a renewal with the new key: if the node knows the new key, the rotation was
// applied.

// signer returns the current signing key.
func (a *Agent) signer() sign.Signer {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sign
}

// newKeys writes a new Nebula key (0640) and a new signing key (0600) into dir.
func newKeys(dir string) (nebulaPub []byte, signer sign.Signer, err error) {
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

func readSigningKey(path string) (sign.Signer, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, nil, fmt.Errorf("%s is not PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s is not Ed25519", path)
	}
	return sign.NewEd25519Signer(priv), b, nil
}

// pendingKeys are new keys in keys/next/.
type pendingKeys struct {
	epoch     uint64
	signer    sign.Signer
	nebulaPub []byte
}

func (a *Agent) loadPending() (*pendingKeys, error) {
	e, err := os.ReadFile(a.path("keys", "next", "epoch"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	epoch, err := strconv.ParseUint(strings.TrimSpace(string(e)), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("keys/next/epoch: %w", err)
	}
	signer, _, err := readSigningKey(a.path("keys", "next", "signing.key"))
	if err != nil {
		return nil, err
	}
	nk, err := os.ReadFile(a.path("keys", "next", "nebula.key"))
	if err != nil {
		return nil, err
	}
	priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(nk)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &pendingKeys{epoch: epoch, signer: signer, nebulaPub: k.PublicKey().Bytes()}, nil
}

// loadKeyState completes a rotation that stopped while commitRotation moved the keys (keys/next/ has the epoch,
// but not both keys), and sets the time of the keys of an older state file.
func (a *Agent) loadKeyState() error {
	e, err := os.ReadFile(a.path("keys", "next", "epoch"))
	if err == nil {
		moved := false
		for _, f := range []string{"nebula.key", "signing.key"} {
			if _, err := os.Stat(a.path("keys", "next", f)); errors.Is(err, os.ErrNotExist) {
				moved = true
			}
		}
		if moved {
			epoch, err := strconv.ParseUint(strings.TrimSpace(string(e)), 10, 64)
			if err != nil {
				return fmt.Errorf("keys/next/epoch: %w", err)
			}
			for _, f := range []string{"nebula.key", "signing.key"} {
				if err := os.Rename(a.path("keys", "next", f), a.path("keys", f)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			signer, _, err := readSigningKey(a.path("keys", "signing.key"))
			if err != nil {
				return err
			}
			a.mu.Lock()
			a.sign = signer
			a.mu.Unlock()
			a.state.KeyEpoch, a.state.KeysCreatedMs = epoch, a.opt.Now().UnixMilli()
			if err := a.saveState(); err != nil {
				return err
			}
			a.log.Info("key rotation completed at the start", "key_epoch", epoch)
			return os.RemoveAll(a.path("keys", "next"))
		}
	}
	if a.state.KeysCreatedMs == 0 {
		fi, err := os.Stat(a.path("keys", "signing.key"))
		if err != nil {
			return err
		}
		a.state.KeysCreatedMs = fi.ModTime().UnixMilli()
		return a.saveState()
	}
	return nil
}

// rotationDue reports whether the keys are older than the key rotation time of the configuration.
func (a *Agent) rotationDue() bool {
	b := a.currentBundle()
	if b == nil || b.GetKeyRotationMs() <= 0 {
		return false
	}
	return a.opt.Now().UnixMilli()-a.state.KeysCreatedMs >= b.GetKeyRotationMs()
}

// rotateKeys rotates the keys when they are due, or completes a rotation with keys in keys/next/.
func (a *Agent) rotateKeys(ctx context.Context, c *client) error {
	p, err := a.loadPending()
	if err != nil {
		return err
	}
	if p == nil {
		if !a.rotationDue() {
			return nil
		}
		dir := a.path("keys", "next")
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		nebPub, signer, err := newKeys(dir)
		if err != nil {
			return err
		}
		epoch := a.state.KeyEpoch + 1
		if err := generation.WriteFileAtomic(filepath.Join(dir, "epoch"), []byte(strconv.FormatUint(epoch, 10)+"\n"), 0o600); err != nil {
			return err
		}
		p = &pendingKeys{epoch: epoch, signer: signer, nebulaPub: nebPub}
	} else {
		// The answer to an earlier rotation may be lost: does the node know the new key?
		tmp := &client{a: a, https: map[string]*http.Client{}, signer: p.signer}
		var resp *connect.Response[apiv1.RenewResponse]
		err := tmp.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
			var err error
			resp, err = s.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true,
				Operational: a.state.DeviceState == "active"}))
			return err
		})
		if err == nil {
			return a.commitRotation(c, p, resp.Msg.GetCerts())
		}
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			return err
		}
	}
	signed, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: a.state.DeviceID,
		KeyEpoch: p.epoch, NewNebulaPubkey: p.nebulaPub, NewSigningPubkey: p.signer.Public().Key,
		TimeMs: a.opt.Now().UnixMilli()}, a.signer(), p.signer)
	if err != nil {
		return err
	}
	var resp *connect.Response[apiv1.RotateKeysResponse]
	err = c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		var err error
		resp, err = s.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: signed}))
		return err
	})
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		// Rejected (for example, a key that is in use): new keys at the next try.
		os.RemoveAll(a.path("keys", "next"))
	}
	if err != nil {
		a.m.rotations.WithLabelValues("error").Inc()
		return fmt.Errorf("key rotation: %w", err)
	}
	return a.commitRotation(c, p, resp.Msg.GetCerts())
}

// commitRotation moves the new keys into keys/ and writes a generation with the certificates of the new keys.
func (a *Agent) commitRotation(c *client, p *pendingKeys, certs *apiv1.CertBundle) error {
	for _, f := range []string{"nebula.key", "signing.key"} {
		if err := os.Rename(a.path("keys", "next", f), a.path("keys", f)); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.sign = p.signer
	a.mu.Unlock()
	a.state.KeyEpoch, a.state.KeysCreatedMs = p.epoch, a.opt.Now().UnixMilli()
	if err := a.saveState(); err != nil {
		return err
	}
	if err := os.RemoveAll(a.path("keys", "next")); err != nil {
		return err
	}
	c.reset()
	a.m.rotations.WithLabelValues("ok").Inc()
	a.log.Info("keys rotated", "key_epoch", p.epoch)
	if b := a.currentBundle(); b != nil {
		if _, err := a.writeGeneration(b, certsOf(certs)); err != nil {
			return err
		}
	}
	return nil
}

func certsOf(b *apiv1.CertBundle) certs {
	return certs{bootstrap: b.GetBootstrapCert(), operational: b.GetOperationalCert()}
}

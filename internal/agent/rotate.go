package agent

import (
	"context"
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
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/sign"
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
	signer, err := a.keys.Signer(SlotNext)
	if err != nil {
		return nil, err
	}
	pub, err := a.keys.NebulaPublic(SlotNext)
	if err != nil {
		return nil, err
	}
	return &pendingKeys{epoch: epoch, signer: signer, nebulaPub: pub}, nil
}

// loadKeyState completes a rotation that stopped while commitRotation moved the keys (keys/next/ has the epoch,
// but not both keys), and sets the time of the keys of an older state file.
func (a *Agent) loadKeyState() error {
	e, err := os.ReadFile(a.path("keys", "next", "epoch"))
	if err == nil && !a.keys.Complete(SlotNext) {
		epoch, err := strconv.ParseUint(strings.TrimSpace(string(e)), 10, 64)
		if err != nil {
			return fmt.Errorf("keys/next/epoch: %w", err)
		}
		if err := a.keys.Promote(); err != nil {
			return err
		}
		signer, err := a.keys.Signer(SlotCurrent)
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
		return a.discardNext()
	}
	if a.state.KeysCreatedMs == 0 {
		t, err := a.keys.Created()
		if err != nil {
			return err
		}
		a.state.KeysCreatedMs = t.UnixMilli()
		return a.saveState()
	}
	return nil
}

// discardNext removes the keys of a rotation and keys/next/ with the epoch file.
func (a *Agent) discardNext() error {
	if err := a.keys.Discard(); err != nil {
		return err
	}
	return os.RemoveAll(a.path("keys", "next"))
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
		if err := a.discardNext(); err != nil {
			return err
		}
		nebPub, signer, err := a.keys.Make(SlotNext)
		if err != nil {
			return err
		}
		epoch := a.state.KeyEpoch + 1
		dir := a.path("keys", "next")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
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
				Operational: a.state.DeviceState == "active" && a.accessMark() == 0, Features: devfeature.Report()}))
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
		resp, err = s.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: signed,
			Features: devfeature.Report()}))
		return err
	})
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		// Rejected (for example, a key that is in use): new keys at the next try.
		_ = a.discardNext()
	}
	if err != nil {
		a.m.rotations.WithLabelValues("error").Inc()
		return fmt.Errorf("key rotation: %w", err)
	}
	return a.commitRotation(c, p, resp.Msg.GetCerts())
}

// commitRotation moves the new keys into keys/ and writes a generation with the certificates of the new keys.
func (a *Agent) commitRotation(c *client, p *pendingKeys, certs *apiv1.CertBundle) error {
	if err := a.keys.Promote(); err != nil {
		return err
	}
	a.mu.Lock()
	a.sign = p.signer
	a.mu.Unlock()
	a.state.KeyEpoch, a.state.KeysCreatedMs = p.epoch, a.opt.Now().UnixMilli()
	if err := a.saveState(); err != nil {
		return err
	}
	if err := a.discardNext(); err != nil {
		return err
	}
	// The state ended the keys of the services with the old device key: a record before it does not count (S-611).
	a.serviceKeysSent.Clear()
	c.reset()
	a.m.rotations.WithLabelValues("ok").Inc()
	a.log.Info("keys rotated", "key_epoch", p.epoch)
	if b := a.currentBundle(); b != nil {
		next := certsOf(certs)
		if a.accessMark() > 0 {
			// S-555: the mark of connection.end_session: the operational certificate only after a login on the device.
			next.operational = nil
		}
		if _, err := a.writeGeneration(b, next); err != nil {
			return err
		}
	}
	return nil
}

func certsOf(b *apiv1.CertBundle) certs {
	return certs{bootstrap: b.GetBootstrapCert(), operational: b.GetOperationalCert()}
}

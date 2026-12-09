package agent

// The grants with a version for each device (release 0.40, plan 47 §6.2, §6.3, question 423): the carrier grant and
// the locked settings. The user accepts the version of this device (the roles of the device as a gateway or an exit
// node, or the locks of its settings); the agent signs the acceptance with the device key and keeps the accepted
// content in agent.json. When the bundle says that the network requires a grant, the agent starts only the roles,
// and applies only the locks, of its own copy (ADR-0014): a node can not make a grant larger. bundle.pb stays as the
// node sent it; the view applies where the agent uses the bundle.

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/settings"
)

// DeviceGrantCopy is the content of a device grant that this device accepted (in agent.json).
type DeviceGrantCopy struct {
	DocumentID string `json:"document_id"`
	Hash       []byte `json:"hash"`
	Content    []byte `json:"content"` // sign.v1.Carrier or sign.v1.LockedSettings
	AcceptedMs int64  `json:"accepted_ms"`
	UserID     string `json:"user_id,omitempty"`
}

// carrierCopy and lockedCopy return the accepted content (nil: none).
func (a *Agent) carrierCopy() *signv1.Carrier {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.state == nil || a.state.Carrier == nil {
		return nil
	}
	c := &signv1.Carrier{}
	if proto.Unmarshal(a.state.Carrier.Content, c) != nil {
		return nil
	}
	return c
}

func (a *Agent) lockedCopy() *signv1.LockedSettings {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.state == nil || a.state.Locked == nil {
		return nil
	}
	l := &signv1.LockedSettings{}
	if proto.Unmarshal(a.state.Locked.Content, l) != nil {
		return nil
	}
	return l
}

// grantView returns the bundle as the agent applies it: when the network requires the carrier grant, only the
// gateway routes and the exit node of the own copy; when it requires the locked settings, a lock that the copy does
// not have applies with the rule simple.
func (a *Agent) grantView(b *apiv1.ConfigBundle) *apiv1.ConfigBundle {
	if b == nil || (!b.GetCarrierRequired() && !b.GetLockedRequired()) {
		return b
	}
	v := proto.Clone(b).(*apiv1.ConfigBundle)
	if b.GetCarrierRequired() {
		c := a.carrierCopy()
		var routes []*apiv1.GatewayRoute
		for _, r := range v.GetGatewayRoutes() {
			if consent.CarrierHasRoute(c, r.GetName(), r.GetCidrs()) { // S-224: the name and the networks
				routes = append(routes, r)
			}
		}
		v.GatewayRoutes = routes
		v.ExitNode = v.GetExitNode() && len(c.GetExitNodes()) > 0
	}
	if b.GetLockedRequired() {
		l := a.lockedCopy()
		for _, s := range v.GetSettings() {
			d := settings.Lookup(s.GetKey())
			if d == nil || d.AdminOnly || s.GetRule() != settings.Locked {
				continue
			}
			if val, err := d.Check(s.GetValue()); err != nil || !consent.LockHas(l, d.Key, val) {
				s.Rule = settings.Simple // the lock waits for the acceptance of this device
			}
		}
	}
	return v
}

// effective is effectiveOf of the view of the grants.
func (a *Agent) effective(b *apiv1.ConfigBundle, o Overrides) map[string]settings.Effective {
	return effectiveOf(a.grantView(b), o)
}

// acceptDeviceGrant accepts the version of this device of a carrier grant or of the locked settings: the agent checks
// the text and the hash itself (the user read this text), signs, and keeps the content.
func (a *Agent) acceptDeviceGrant(ctx context.Context, doc *apiv1.Document, hash []byte, userID string) error {
	a.mu.RLock()
	deviceID, networkID := a.state.DeviceID, a.chain.Current().GetNetworkId()
	a.mu.RUnlock()
	if err := consent.CheckDeviceGrant(doc, deviceID); err != nil {
		return err
	}
	if !bytes.Equal(consent.DocumentHash(networkID, doc), doc.GetHash()) || !bytes.Equal(doc.GetHash(), hash) {
		return errors.New("the grant has a new version: read it again")
	}
	var content proto.Message = doc.GetCarrier()
	if doc.GetType() == consent.TypeLockedSettings {
		content = doc.GetLockedSettings()
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(content)
	if err != nil {
		return err
	}
	if _, err := a.recordGrant(ctx, doc.GetId(), doc.GetHash(), userID, "accept", 0); err != nil {
		return err
	}
	cp := &DeviceGrantCopy{DocumentID: doc.GetId(), Hash: doc.GetHash(), Content: raw, AcceptedMs: a.opt.Now().UnixMilli(),
		UserID: userID}
	a.mu.Lock()
	if doc.GetType() == consent.TypeCarrier {
		a.state.Carrier = cp
	} else {
		a.state.Locked = cp
	}
	a.mu.Unlock()
	a.log.Info("grant accepted on this device", "type", doc.GetType(), "document", doc.GetId())
	if err := a.saveState(); err != nil {
		return err
	}
	return a.rewrite(a.currentBundle())
}

// withdrawDeviceGrant withdraws a carrier grant or the locked settings: first locally (the roles stop and the locks
// end at once: the generation is written again), then the report to a node. It reports false when the document is
// not a device grant of this device.
func (a *Agent) withdrawDeviceGrant(ctx context.Context, id string) (bool, error) {
	a.mu.Lock()
	var cp *DeviceGrantCopy
	// S-225 (SR-2026-12-09b): the type names the local copy too: the frontends withdraw without the list of a node.
	switch {
	case a.state.Carrier != nil && (id == a.state.Carrier.DocumentID || id == consent.TypeCarrier):
		cp, a.state.Carrier = a.state.Carrier, nil
	case a.state.Locked != nil && (id == a.state.Locked.DocumentID || id == consent.TypeLockedSettings):
		cp, a.state.Locked = a.state.Locked, nil
	}
	a.mu.Unlock()
	if cp == nil {
		return false, nil
	}
	if err := a.saveState(); err != nil {
		return true, err
	}
	a.log.Info("grant withdrawn on this device", "document", cp.DocumentID)
	if err := a.rewrite(a.currentBundle()); err != nil {
		return true, err
	}
	if _, err := a.recordGrant(ctx, cp.DocumentID, cp.Hash, cp.UserID, "withdraw", 0); err != nil {
		return true, fmt.Errorf("the grant is withdrawn on this device; the report to the node failed: %w", err)
	}
	return true, nil
}

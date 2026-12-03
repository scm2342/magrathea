package fsm

import (
	"context"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// applyRevokeDeviceSelf revokes a device that leaves its network ("Forget network", release 0.33, plan 41 §2.2,
// ADR-0070 P-01). A server node submits the entry (node-signed envelope); the body is signed by the signing key of
// the device (purpose "device-leave"), so a node alone can not revoke a device with it. The body can be old (a text
// that an admin sends later, P-12): the time of the node counts. A revoked device stays revoked (a repeated body
// changes nothing). Not for an unmanaged client (it has no key of its own on a device of Magrathea).
func applyRevokeDeviceSelf(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RevokeDeviceSelf{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RevokeDeviceSelf")
	}
	r := &signv1.DeviceSelfRevocation{}
	if err := proto.Unmarshal(p.GetRevocation().GetBody(), r); err != nil {
		return reject("malformed self-revocation")
	}
	switch {
	case r.GetVersion() != 1:
		return reject("self-revocation version %d", r.GetVersion())
	case r.GetNetworkId() != net.id:
		return reject("the self-revocation is for another network")
	case r.GetTimeMs() <= 0 || p.GetTimeMs() <= 0:
		return reject("no time")
	case r.GetTimeMs() > p.GetTimeMs()+maxClockSkewMs:
		return reject("the self-revocation is from the future")
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	var state string
	var key []byte
	err = a.tx.QueryRowContext(ctx, `SELECT state, signing_pubkey FROM devices WHERE id = ? AND network_id = ?`,
		r.GetDeviceId(), net.id).Scan(&state, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("unknown device %s", r.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeLeave, p.GetRevocation(), sign.DeviceKey(key)); err != nil {
		return reject("signature: %v", err)
	}
	c := &changeSet{apply: a, net: net, author: r.GetDeviceId(), now: p.GetTimeMs()}
	if unmanaged, err := c.exists(ctx, `SELECT 1 FROM unmanaged_devices WHERE device_id = ?`, r.GetDeviceId()); err != nil {
		return err
	} else if unmanaged {
		return reject("device %s is an unmanaged client", r.GetDeviceId())
	}
	if state == "revoked" {
		return nil
	}
	return c.changeDeviceState(ctx, &raftv1.SetDeviceState{DeviceId: r.GetDeviceId(), State: "revoked"})
}

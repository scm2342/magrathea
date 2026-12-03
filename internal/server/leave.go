package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// LeaveNetwork revokes a device with a self-revocation that the device signed ("Forget network", release 0.33,
// plan 41 §2.2, ADR-0070 P-01 and P-12). Any sender, also later: the signature of the device is the proof, and the
// state machine checks it again. The rate limit is the one of the enrollment (per source).
func (e *enrollService) LeaveNetwork(ctx context.Context, req *connect.Request[apiv1.LeaveNetworkRequest]) (*connect.Response[apiv1.LeaveNetworkResponse], error) {
	s := e.s
	var resp *connect.Response[apiv1.LeaveNetworkResponse]
	err := s.limitedEnroll(ctx, req.Peer().Addr, func() error {
		signed := req.Msg.GetRevocation()
		r := &signv1.DeviceSelfRevocation{}
		if err := proto.Unmarshal(signed.GetBody(), r); err != nil || r.GetVersion() != 1 || r.GetDeviceId() == "" {
			return invalid("malformed self-revocation")
		}
		n, err := s.network(ctx)
		if err != nil {
			return err
		}
		if r.GetNetworkId() != n.id {
			return invalid("the self-revocation is for another network")
		}
		var state string
		var key []byte
		err = s.cfg.State.QueryRowContext(ctx, `SELECT state, signing_pubkey FROM devices WHERE id = ?`, r.GetDeviceId()).
			Scan(&state, &key)
		if errors.Is(err, sql.ErrNoRows) {
			return connect.NewError(connect.CodeNotFound, errors.New("no device "+r.GetDeviceId()))
		}
		if err != nil {
			return err
		}
		if err := sign.VerifyAll(sign.PurposeLeave, signed, sign.DeviceKey(key)); err != nil {
			return connect.NewError(connect.CodePermissionDenied, errors.New("the self-revocation is not signed by the device"))
		}
		if state == "revoked" {
			resp = connect.NewResponse(&apiv1.LeaveNetworkResponse{AlreadyRevoked: true})
			return nil
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_SELF,
			&raftv1.RevokeDeviceSelf{Revocation: signed, TimeMs: s.cfg.Now().UnixMilli()})
		if err != nil {
			return err
		}
		if err := s.apply(ctx, entry); err != nil {
			s.log.Info("self-revocation refused", "device", r.GetDeviceId(), "error", err)
			return err
		}
		s.log.Info("device left the network (self-revocation)", "device", r.GetDeviceId())
		s.audit(ctx, r.GetDeviceId(), auditDeviceLeft, r.GetDeviceId(), map[string]any{
			"reason": "left by the device", "os_user": clipOSUser(textsafe.Clean(r.GetOsUser())),
			"source": sourceKey(req.Peer().Addr)})
		resp = connect.NewResponse(&apiv1.LeaveNetworkResponse{})
		return nil
	})
	return resp, err
}

// clipOSUser keeps at most 64 bytes of the OS user of a self-revocation (S-82): a long text must not replace the
// details of the audit event (its source and reason) with "truncated".
func clipOSUser(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "…"
}

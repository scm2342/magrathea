package statemodel

// The statements of the device keys (release 0.60, plan 79 §4.11, ADR-0105 item 11): each voter signs the current
// signing key of each active device in the scope of a gatekeeper. The voter (internal/server) and the state machine
// (internal/fsm) read the same content here.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// DeviceKeyVersion is the version of a DeviceKeyStatement.
const DeviceKeyVersion = 1

// DeviceKey returns the content of the statement on the device key of the device (without the voter, the times): nil
// when the device needs no statement (before the gate gatekeeper/verdicts, not active, or in the scope of no
// gatekeeper).
func DeviceKey(ctx context.Context, q Querier, deviceID string) (*signv1.DeviceKeyStatement, error) {
	if gate, err := gatekeeperGate(ctx, q); err != nil || !gate {
		return nil, err
	}
	st := &signv1.DeviceKeyStatement{Version: DeviceKeyVersion, DeviceId: deviceID}
	err := q.QueryRowContext(ctx, `SELECT d.network_id, d.signing_pubkey, d.key_epoch FROM devices d
		WHERE d.id = ? AND d.state = 'active' AND EXISTS (SELECT 1 FROM gatekeeper_scope s WHERE s.device_id = d.id)`,
		deviceID).Scan(&st.NetworkId, &st.SigningPubkey, &st.KeyEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return st, nil
}

// DeviceKeyDevices returns the devices that need a statement on their device key (sorted; none before the gate).
func DeviceKeyDevices(ctx context.Context, q Querier) ([]string, error) {
	if gate, err := gatekeeperGate(ctx, q); err != nil || !gate {
		return nil, err
	}
	return list(ctx, q, `SELECT d.id FROM devices d WHERE d.state = 'active'
		AND EXISTS (SELECT 1 FROM gatekeeper_scope s WHERE s.device_id = d.id) ORDER BY d.id`)
}

// SameDeviceKey reports whether the statement s has the content of want: the network, the device, the key and the key
// epoch.
func SameDeviceKey(want, s *signv1.DeviceKeyStatement) bool {
	return want != nil && s != nil && s.GetVersion() == DeviceKeyVersion && want.GetNetworkId() == s.GetNetworkId() &&
		want.GetDeviceId() == s.GetDeviceId() && bytes.Equal(want.GetSigningPubkey(), s.GetSigningPubkey()) &&
		want.GetKeyEpoch() == s.GetKeyEpoch()
}

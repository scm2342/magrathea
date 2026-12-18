package wgbridge

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// StatusDir is the runtime directory of the unit magrathea-wgbridge: the status file of each bridge
// (<StatusDir>/<bridge ID>.json). The agent reads it for the reports of the handshakes (plan 58 §6).
const StatusDir = "/run/magrathea-wgbridge"

// ServerStatusDir is the runtime directory of the unit magrathea-server-wgbridge (the bridges of a server node).
const ServerStatusDir = "/run/magrathea-server-wgbridge"

// Status is the status file of a bridge for the agent: the last handshake of each peer.
type Status struct {
	BridgeID string       `json:"bridge_id"`
	TimeMs   int64        `json:"time_ms"`
	Peers    []PeerReport `json:"peers"`
}

// PeerReport is the state of one peer in the status file.
type PeerReport struct {
	ID          string `json:"id"`
	HandshakeMs int64  `json:"handshake_ms,omitempty"`
	Rx          uint64 `json:"rx"`
	Tx          uint64 `json:"tx"`
}

// maxStatusSize limits the status file: 253 peers.
const maxStatusSize = 64 << 10

// ReadStatus reads the status file of a bridge in dir. The ID of the file must be the ID of the bridge.
func ReadStatus(dir, bridgeID string) (*Status, error) {
	if !ValidID(bridgeID) {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(filepath.Join(dir, bridgeID+".json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := &Status{}
	if err := json.NewDecoder(io.LimitReader(f, maxStatusSize)).Decode(s); err != nil {
		return nil, err
	}
	if s.BridgeID != bridgeID {
		return nil, os.ErrInvalid
	}
	return s, nil
}

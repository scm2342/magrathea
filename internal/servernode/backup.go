package servernode

import (
	"context"
	"errors"
	"time"

	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/cluster"
	"github.com/scm2342/magrathea/internal/raftnode"
	"google.golang.org/protobuf/proto"
)

// makeBackup returns the backup of the state of this node (ADR-0046): its newest checkpoint with the attestations
// of the voters of the current manifest (its own one, and the others through the cluster connections), and the
// entries after it.
func (rt *runtime) makeBackup(ctx context.Context, d *cluster.Dialer) (*backupv1.Backup, error) {
	cp, h, last, snap, err := rt.raft.BackupSnapshot()
	if errors.Is(err, raftnode.ErrNoCheckpoint) {
		// A new network: the first checkpoint at a multiple of the distance can be far away. Ask for one now.
		if _, err := rt.srv.Checkpoint(ctx); err != nil {
			return nil, err
		}
		cp, h, last, snap, err = rt.raft.BackupSnapshot()
	}
	if err != nil {
		return nil, err
	}
	m, err := rt.srv.CurrentManifest(ctx)
	if err != nil {
		return nil, err
	}
	b := &backupv1.Backup{Version: 1, NetworkFingerprint: rt.fingerprint, NodeId: rt.cfg.NodeID,
		CreatedMs: time.Now().UnixMilli(), CheckpointIndex: cp, StateHash: h[:], Snapshot: snap, LastIndex: last}
	for _, n := range m.GetNodes() {
		if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		var raw []byte
		if n.GetId() == rt.cfg.NodeID {
			raw = rt.attest.Get(cp)
		} else {
			// A voter records the attestation when it applies the checkpoint: try again for some seconds.
			actx, cancel := context.WithTimeout(ctx, 15*time.Second)
			for {
				raw, err = d.Attestation(actx, n.GetId(), cp)
				if (err == nil && raw != nil) || actx.Err() != nil {
					break
				}
				select {
				case <-actx.Done():
				case <-time.After(500 * time.Millisecond):
				}
			}
			cancel()
			if err != nil {
				rt.log.Warn("backup: no attestation", "node", n.GetName(), "error", err)
				continue
			}
		}
		if raw == nil {
			continue
		}
		s := &signv1.Signed{}
		if proto.Unmarshal(raw, s) == nil {
			b.Attestations = append(b.Attestations, s)
		}
	}
	return b, nil
}

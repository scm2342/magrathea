package servernode

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"google.golang.org/protobuf/proto"
)

// errRestart: the node starts again with its new keys (F11c, ADR-0048).
var errRestart = errors.New("servernode: start again with the new node keys")

// keysRound switches to new keys that the manifest has, or proposes new keys after a request of an admin; it also
// signs the proposed keys of the other nodes as a voter.
func (rt *runtime) keysRound(ctx context.Context) {
	if err := rt.syncKeys(ctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("node keys", "error", err)
	}
	if _, err := rt.srv.SignNodeKeysRound(ctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("node keys signatures", "error", err)
	}
}

func (rt *runtime) syncKeys(ctx context.Context) error {
	m, err := rt.srv.CurrentManifest(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var apiKey, voteKey []byte
	for _, n := range m.GetNodes() {
		if n.GetId() == rt.cfg.NodeID {
			apiKey, voteKey = n.GetApiPubkey(), n.GetVotePubkey()
		}
	}
	// The switch (signer.Local.SyncKeys): the node starts again with the new keys.
	switched, err := rt.keys.SyncKeys(apiKey, voteKey, time.Now())
	if err != nil {
		return err
	}
	if switched {
		// The NodeCert of the root for the new key (with an offline root): the join descriptors of this node.
		if nc, err := rt.srv.OwnNodeCert(ctx); err != nil {
			return err
		} else if nc != nil {
			b, err := proto.Marshal(nc)
			if err != nil {
				return err
			}
			if err := generation.WriteFileAtomic(filepath.Join(rt.dir, "keys", "node-cert.pb"), b, 0o640); err != nil {
				return err
			}
		}
		rt.log.Info("node keys: the manifest has the new keys; the node starts again with them")
		if rt.restart != nil {
			rt.restart()
		}
		return nil
	}
	requested, err := rt.srv.NodeKeysRequested(ctx)
	if err != nil || !requested || time.Since(rt.keysProposedAt) < caRetry {
		return err
	}
	next, nextVote, err := rt.keys.NextKeys(true)
	if err != nil {
		return err
	}
	rt.log.Info("node keys: an admin asked for new keys; propose them")
	if err := rt.srv.ProposeNodeKeys(ctx, next, nextVote); err != nil {
		rt.keysProposedAt = time.Now()
		return err
	}
	return nil
}

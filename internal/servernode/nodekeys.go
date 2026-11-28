package servernode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/server"
	"google.golang.org/protobuf/proto"
)

// errRestart: the node starts again with its new keys (F11c, ADR-0048).
var errRestart = errors.New("servernode: start again with the new node keys")

func keyFile(dir, name string) string { return filepath.Join(dir, "keys", name) }

func writeEd25519(path string, key ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

// loadOptional is loadEd25519; a missing file is nil without an error.
func loadOptional(path string) (ed25519.PrivateKey, error) {
	k, err := loadEd25519(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return k, err
}

// previousKey returns the node key before the last rotation during the overlap (server.KeyOverlap), else nil; after
// the overlap, its files go.
func previousKey(dir string, now time.Time) ed25519.PrivateKey {
	b, err := os.ReadFile(keyFile(dir, "node-old.since"))
	if err != nil {
		return nil
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || now.Sub(time.UnixMilli(ms)) > server.KeyOverlap {
		_ = os.Remove(keyFile(dir, "node-old.key"))
		_ = os.Remove(keyFile(dir, "node-old.since"))
		return nil
	}
	k, _ := loadOptional(keyFile(dir, "node-old.key"))
	return k
}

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
	next, err := loadOptional(keyFile(rt.dir, "node-next.key"))
	if err != nil {
		return err
	}
	nextVote, err := loadOptional(keyFile(rt.dir, "vote-next.key"))
	if err != nil {
		return err
	}
	// The switch, in an order that a stop at each step can complete: the old key first to node-old.key.
	if next != nil && bytes.Equal(apiKey, next.Public().(ed25519.PublicKey)) {
		if err := writeEd25519(keyFile(rt.dir, "node-old.key"), rt.nodeKey); err != nil {
			return err
		}
		if err := generation.WriteFileAtomic(keyFile(rt.dir, "node-old.since"),
			[]byte(strconv.FormatInt(time.Now().UnixMilli(), 10)+"\n"), 0o600); err != nil {
			return err
		}
		if err := os.Rename(keyFile(rt.dir, "node-next.key"), keyFile(rt.dir, "node.key")); err != nil {
			return err
		}
		next = nil
	}
	if next == nil && nextVote != nil && bytes.Equal(voteKey, nextVote.Public().(ed25519.PublicKey)) {
		if err := os.Rename(keyFile(rt.dir, "vote-next.key"), keyFile(rt.dir, "vote.key")); err != nil {
			return err
		}
		// The NodeCert of the root for the new key (with an offline root): the join descriptors of this node.
		if nc, err := rt.srv.OwnNodeCert(ctx); err != nil {
			return err
		} else if nc != nil {
			b, err := proto.Marshal(nc)
			if err != nil {
				return err
			}
			if err := generation.WriteFileAtomic(keyFile(rt.dir, "node-cert.pb"), b, 0o640); err != nil {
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
	if next == nil || nextVote == nil {
		if _, next, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
		if _, nextVote, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
		if err := writeEd25519(keyFile(rt.dir, "vote-next.key"), nextVote); err != nil {
			return err
		}
		if err := writeEd25519(keyFile(rt.dir, "node-next.key"), next); err != nil {
			return err
		}
	}
	rt.log.Info("node keys: an admin asked for new keys; propose them")
	if err := rt.srv.ProposeNodeKeys(ctx, next, nextVote); err != nil {
		rt.keysProposedAt = time.Now()
		return err
	}
	return nil
}

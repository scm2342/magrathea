package servernode

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/raftnode"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

// recoveryFile: the manifest of a recovery with an offline root; the node sends it to its new cluster after the
// start (RecoverCluster).
const recoveryFile = "recover-manifest.pb"

// RecoveryInfo is the state of the local replica: the admin selects the node with the newest replica (plans/08 G8).
type RecoveryInfo struct {
	AppliedIndex uint64
	FreshAt      time.Time // the state was confirmed current (zero: unknown)
	Nodes        int       // active nodes in the state
	Root         bool      // the network has an offline root
}

// ReplicaInfo returns the RecoveryInfo of the node in dir.
func ReplicaInfo(ctx context.Context, dir string) (RecoveryInfo, error) {
	var info RecoveryInfo
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return info, err
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `SELECT applied_index FROM fsm_state`).Scan(&info.AppliedIndex); err != nil {
		return info, err
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE state = 'active'`).Scan(&info.Nodes); err != nil {
		return info, err
	}
	chain, err := stateChain(ctx, db)
	if err != nil {
		return info, err
	}
	info.Root = len(chain.Current().GetRootPubkey()) > 0
	if b, err := os.ReadFile(filepath.Join(dir, "fresh-at")); err == nil {
		if ms, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			info.FreshAt = time.UnixMilli(ms)
		}
	}
	return info, nil
}

// stateChain returns the manifest chain of a state database (version 1 is the anchor of the state).
func stateChain(ctx context.Context, db *sql.DB) (*manifest.Chain, error) {
	raws, err := db.QueryContext(ctx, `SELECT signed FROM manifests ORDER BY version`)
	if err != nil {
		return nil, err
	}
	var list []*signv1.Signed
	for raws.Next() {
		var raw []byte
		if err := raws.Scan(&raw); err != nil {
			raws.Close()
			return nil, err
		}
		m := &signv1.Signed{}
		if err := proto.Unmarshal(raw, m); err != nil {
			raws.Close()
			return nil, err
		}
		list = append(list, m)
	}
	raws.Close()
	if len(list) == 0 {
		return nil, errors.New("servernode: no manifest in the state")
	}
	chain, err := manifest.New(list[0], manifest.Fingerprint(list[0]))
	if err != nil {
		return nil, err
	}
	for _, m := range list[1:] {
		if err := chain.Append(m); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// Recover makes the stopped node of dir a new cluster with one voter (plans/08 G8, ADR-0027: `magrathea server
// recover`, root access on the node). Raft keeps the state of the node. With an offline root, root signs the next
// manifest, in which this node is the only voter; the node sends it to its cluster after the start. Without an
// offline root, the manifest can not change (the old voters must sign it): the other nodes keep their roles.
func Recover(ctx context.Context, dir string, root sign.Signer) error {
	cfg, err := LoadConfig(dir)
	if err != nil {
		return err
	}
	fp, err := hex.DecodeString(cfg.Fingerprint)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return err
	}
	defer db.Close()
	chain, err := stateChain(ctx, db)
	if err != nil {
		return err
	}
	hasRoot := len(chain.Current().GetRootPubkey()) > 0
	switch {
	case hasRoot && root == nil:
		return errors.New("servernode: the network has an offline root: it must sign (-root-detached, or -root-key with -root-on-node)")
	case !hasRoot && root != nil:
		return errors.New("servernode: the network has no offline root")
	}
	// The root signs first: a detached signature can fail or stop, and the recovery must not be half done.
	var raw []byte
	if root != nil {
		next := proto.Clone(chain.Current()).(*signv1.Manifest)
		fsm.RecoveryManifest(next, cfg.NodeID)
		body, err := chain.Next(next)
		if err != nil {
			return err
		}
		signed, err := sign.Sign(sign.PurposeManifest, body, root)
		if err != nil {
			return err
		}
		if raw, err = proto.Marshal(signed); err != nil {
			return err
		}
	}
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fp})
	if err != nil {
		return err
	}
	if err := raftnode.Recover(raftnode.Config{NodeID: cfg.NodeID, DataDir: dir, FSM: f, DB: db, LogOutput: io.Discard}); err != nil {
		return err
	}
	// S-48: the recovered node is the new cluster; a marker of an old voter (ADR-0063) does not apply any more.
	if err := os.Remove(filepath.Join(dir, staleVoterFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if root == nil {
		return nil
	}
	return generation.WriteFileAtomic(filepath.Join(dir, recoveryFile), raw, 0o640)
}

// NetworkRoot returns the offline root of the network of the node in dir (nil: none), for the detached signer of
// a recovery (ADR-0044).
func NetworkRoot(ctx context.Context, dir string) (ed25519.PublicKey, error) {
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	chain, err := stateChain(ctx, db)
	if err != nil {
		return nil, err
	}
	if r := chain.Current().GetRootPubkey(); len(r) == ed25519.PublicKeySize {
		return ed25519.PublicKey(r), nil
	}
	return nil, nil
}

// Rejoin makes a node of the old cluster a member of a recovered cluster (plans/08 G8): it deletes the Raft data
// and the state of the node, gets the manifest chain from a node of the new cluster (address https://host:port)
// and checks it against the fingerprint, and starts the next `server run` without state (the leader sends it). The
// keys and the local database stay: the node sends its local queues and issue logs to the new cluster.
func Rejoin(ctx context.Context, dir, address string) error {
	cfg, err := LoadConfig(dir)
	if err != nil {
		return err
	}
	fp, err := hex.DecodeString(cfg.Fingerprint)
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}} // the manifest chain is checked below
	resp, err := apiv1connect.NewEnrollServiceClient(hc, strings.TrimSuffix(address, "/")).GetNetworkManifests(ctx,
		connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
	if err != nil {
		return fmt.Errorf("servernode: manifests of %s: %w", address, err)
	}
	ms := resp.Msg.GetManifests()
	if len(ms) == 0 {
		return errors.New("servernode: no manifest")
	}
	chain, err := manifest.New(ms[0], fp)
	if err != nil {
		return fmt.Errorf("servernode: manifest version 1: %w", err)
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return fmt.Errorf("servernode: manifest chain: %w", err)
		}
	}
	found := false
	for _, n := range chain.Current().GetNodes() {
		found = found || n.GetId() == cfg.NodeID
	}
	if !found {
		return errors.New("servernode: the cluster does not have this node (removed?)")
	}
	for _, p := range []string{"raft", "state.db", "state.db-wal", "state.db-shm", "fresh-at", recoveryFile, staleVoterFile} {
		if err := os.RemoveAll(filepath.Join(dir, p)); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "trust"), 0o750); err != nil {
		return err
	}
	for i, m := range chain.Signed(0) {
		mb, err := proto.Marshal(m)
		if err != nil {
			return err
		}
		if err := generation.WriteFileAtomic(filepath.Join(dir, "trust", strconv.Itoa(i+1)+".pb"), mb, 0o640); err != nil {
			return err
		}
	}
	cfg.Join = true
	nb, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(filepath.Join(dir, "node.json"), nb, 0o640)
}

// applyRecovery sends the manifest of a recovery once, when this node is the leader (plans/08 G8).
func (rt *runtime) applyRecovery(ctx context.Context) {
	file := filepath.Join(rt.dir, recoveryFile)
	raw, err := os.ReadFile(file)
	if err != nil || !rt.raft.IsLeader() {
		return
	}
	m := &signv1.Signed{}
	if err := proto.Unmarshal(raw, m); err != nil {
		rt.log.Error("recovery manifest", "error", err)
		return
	}
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := rt.srv.ApplyRecovery(actx, m); err != nil {
		rt.log.Error("recovery manifest", "error", err)
		if !strings.Contains(err.Error(), "rejected") {
			return // no quorum yet: again at the next step
		}
	}
	os.Remove(file)
}

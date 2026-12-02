package servernode

// The guard against old voters after a recovery (ADR-0063, plan 38 §2.3): before its Raft starts, and each 5 minutes
// while it runs, a voter asks the other nodes of its manifest for their manifest chain. When a newer manifest makes
// it a non-voter or removes it, the node is an old voter: it must not start (or keep) its Raft, because two old voters
// can elect a leader of the old cluster. It writes the marker file staleVoterFile and stops; `magrathea server
// rejoin` removes the marker.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/store"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// staleVoterFile is the marker of an old voter: the node does not start until `magrathea server rejoin`.
const staleVoterFile = "stale-voter"

// guardTimeout is the longest wait for the answers of the other nodes; guardEvery the interval while the node runs.
const (
	guardTimeout = 10 * time.Second
	guardEvery   = 5 * time.Minute
	// divergedGuardEvery is the shortest interval of the guard after the refusals of a log (raftnode.ErrDiverged).
	divergedGuardEvery = 30 * time.Second
)

// ErrStaleVoter: a newer manifest of the network makes this node a non-voter or removes it (ADR-0063). The node must
// run `magrathea server rejoin`. The exit code of `magrathea server run` is ExitStaleVoter; the systemd unit does not
// start the node again with this code.
var ErrStaleVoter = errors.New("servernode: this node is an old voter (a newer manifest of the network makes it a " +
	"non-voter or removes it, for example after `magrathea server recover`): run `magrathea server rejoin`")

// ExitStaleVoter is the exit code of `magrathea server run` for ErrStaleVoter (RestartPreventExitStatus).
const ExitStaleVoter = 78

// guardPeer is another node of the manifest, the addresses of its API, and the pin of its TLS key.
type guardPeer struct {
	id    string
	addrs []string
	pin   []byte
}

// fetchChain returns the manifest chain that a node gives at an address (host:port), with the pin of its TLS key.
type fetchChain func(ctx context.Context, addr string, pin []byte) ([]*signv1.Signed, error)

// guardMaxBytes is the largest answer of a node to the guard (S-46).
const guardMaxBytes = 4 << 20

// staleVoter checks whether a newer manifest that one of the peers gives makes node a non-voter or removes it, while
// local (the newest manifest of this node) has it as a voter. It verifies each chain against the fingerprint of the
// network (the signatures of the root or of the voters); it does not trust the node that gives it. An empty result:
// no newer manifest that demotes this node (also when no peer answers: ADR-0063 starts the node then).
func staleVoter(ctx context.Context, node string, local *signv1.Manifest, fp []byte, peers []guardPeer,
	fetch fetchChain) string {
	if role(local, node) != signv1.ManifestNode_ROLE_VOTER {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	var mu sync.Mutex
	var reason string
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.id == node {
			continue
		}
		for _, addr := range p.addrs {
			wg.Go(func() {
				ms, err := fetch(ctx, addr, p.pin)
				if err != nil || len(ms) == 0 {
					return
				}
				chain, err := manifest.New(ms[0], fp)
				if err != nil {
					return
				}
				for _, m := range ms[1:] {
					if chain.Append(m) != nil {
						return
					}
				}
				cur := chain.Current()
				if cur.GetVersion() <= local.GetVersion() {
					return
				}
				what := "removes it"
				if role(cur, node) == signv1.ManifestNode_ROLE_NONVOTER {
					what = "makes it a non-voter"
				} else if role(cur, node) == signv1.ManifestNode_ROLE_VOTER {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				if reason == "" {
					reason = fmt.Sprintf("the manifest version %d of node %s (%s) %s; this node has version %d",
						cur.GetVersion(), p.id, addr, what, local.GetVersion())
					cancel() // one answer is sufficient
				}
			})
		}
	}
	wg.Wait()
	return reason
}

// role returns the role of the node in the manifest (UNSPECIFIED: not in it).
func role(m *signv1.Manifest, node string) signv1.ManifestNode_Role {
	for _, n := range m.GetNodes() {
		if n.GetId() == node {
			return n.GetRole()
		}
	}
	return signv1.ManifestNode_ROLE_UNSPECIFIED
}

// fetchNetworkManifests asks a node for its chain with the public call GetNetworkManifests (as `server rejoin`), with
// the pin of the node in the manifest of this node (ADR-0063; also the cross-signed key after a rotation) and a limit
// of the answer (S-46). The chain is also checked against the fingerprint.
func fetchNetworkManifests(ctx context.Context, addr string, pin []byte) ([]*signv1.Signed, error) {
	if len(pin) == 0 {
		return nil, errors.New("servernode: the node has no pin in the manifest")
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlspin.ClientConfig([][]byte{pin})}}
	resp, err := apiv1connect.NewEnrollServiceClient(hc, "https://"+addr, connect.WithReadMaxBytes(guardMaxBytes)).
		GetNetworkManifests(ctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetManifests(), nil
}

// guardStart runs the guard before Raft starts: with the manifest chain of the state of the node (none: a new node
// that joins, no guard).
func guardStart(ctx context.Context, dir string, cfg NodeConfig, log *slog.Logger) error {
	if _, err := os.Stat(filepath.Join(dir, "state.db")); err != nil {
		return nil
	}
	fp, err := hex.DecodeString(cfg.Fingerprint)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return err
	}
	chain, err := stateChain(ctx, db)
	if err != nil {
		db.Close()
		return nil // no manifest yet: a node that joins
	}
	local := chain.Current()
	peers := &nodePeers{apiPort: cfg.APIPort, dir: dir}
	peers.setDB(db)
	r := staleVoter(ctx, cfg.NodeID, local, fp, guardPeers(local, peers.Addresses), fetchNetworkManifests)
	db.Close()
	if r == "" {
		return nil
	}
	log.Error("an old voter: the node does not start its Raft (run magrathea server rejoin)", "reason", r)
	if err := markStale(dir, r); err != nil {
		return err
	}
	return fmt.Errorf("%w (%s)", ErrStaleVoter, r)
}

// guardPeers returns the other nodes of the manifest with the addresses of their API.
func guardPeers(m *signv1.Manifest, addresses func(id string) []string) []guardPeer {
	var out []guardPeer
	for _, n := range m.GetNodes() {
		out = append(out, guardPeer{id: n.GetId(), addrs: addresses(n.GetId()), pin: n.GetTlsSpkiHash()})
	}
	return out
}

// markStale writes the marker of an old voter with the reason.
func markStale(dir, reason string) error {
	return os.WriteFile(filepath.Join(dir, staleVoterFile), []byte(reason+"\n"), 0o640)
}

// staleMarker returns the reason in the marker of an old voter (empty: no marker).
func staleMarker(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, staleVoterFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

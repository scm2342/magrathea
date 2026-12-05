package servernode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/backup"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/raftnode"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

// restoreFile: the restore entry (RecoverCluster version 2) that the new node sends after its start.
const restoreFile = "recover-restore.pb"

// RestoreOptions are the options of `magrathea server recover -from-backup` (ADR-0046).
type RestoreOptions struct {
	Dir             string
	Backup          []byte // the encrypted file
	Identities      []age.Identity
	Root            sign.Signer // the offline root: it signs the manifest and the NodeCert of the new node
	Name            string      // the name of the new node
	NebulaEndpoints []string
	NodeConfig      // Listen, APIPort, APIEndpoints, NebulaSocket, …
}

// RestoreResult is the owner invitation of a restore (ADR-0050).
type RestoreResult struct {
	JoinText, JoinFile string
	OwnerLogin         string
	LastIndex          uint64
}

// RestoreBackup makes a new server node from a backup (ADR-0046, ADR-0050): it checks the backup (the attestations
// of the voters), makes the keys of the new node, installs the state, and prepares the restore entry with the
// manifest that the root signs (the new node the only voter) and a new owner invitation. `server run` then
// starts the node, which sends the entry.
func RestoreBackup(ctx context.Context, o RestoreOptions) (*RestoreResult, error) {
	if o.Root == nil {
		return nil, errors.New("servernode: a restore needs the offline root (ADR-0046)")
	}
	if _, err := os.Stat(filepath.Join(o.Dir, "node.json")); err == nil {
		return nil, fmt.Errorf("servernode: %s has a node already", o.Dir)
	}
	b, _, err := backup.Open(o.Backup, o.Identities...) // format 1 or 2 (plan 44 §3.7: a header must match the content)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	if _, err := backup.Verify(ctx, b, o.Dir); err != nil {
		return nil, err
	}
	// The keys of the new node and its request (as prepare-join).
	if _, err := PrepareJoin(PrepareOptions{Dir: o.Dir, Name: o.Name, NebulaEndpoints: o.NebulaEndpoints,
		NodeConfig: o.NodeConfig}); err != nil {
		return nil, err
	}
	rawReq, err := os.ReadFile(filepath.Join(o.Dir, "join-request.pb"))
	if err != nil {
		return nil, err
	}
	sreq, req := &signv1.Signed{}, &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(rawReq, sreq); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(sreq.GetBody(), req); err != nil {
		return nil, err
	}
	// The state of the backup.
	db, err := store.Open(ctx, filepath.Join(o.Dir, "state.db"), store.KindState)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: b.GetNetworkFingerprint()})
	if err != nil {
		return nil, err
	}
	if err := raftnode.InstallBackup(raftnode.Config{NodeID: req.GetNodeId(), DataDir: o.Dir, FSM: f, DB: db,
		LogOutput: io.Discard}, b.GetSnapshot(), b.GetLastIndex()); err != nil {
		return nil, err
	}
	chain, err := backup.Chain(ctx, db, b.GetNetworkFingerprint())
	if err != nil {
		return nil, err
	}
	cur := chain.Current()
	if string(cur.GetRootPubkey()) != string(o.Root.Public().Key) {
		return nil, errors.New("servernode: the backup is of a network with another offline root")
	}
	taken, err := fsm.NodeNames(ctx, db)
	if err != nil {
		return nil, err
	}
	body, err := chain.Next(fsm.RestoreManifest(cur, req, taken))
	if err != nil {
		return nil, err
	}
	// The owner invitation (as server init).
	var ownerID, ownerLogin, networkName string
	if err := db.QueryRowContext(ctx, `SELECT u.id, u.login FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE r.role = 'owner' AND u.state != 'disabled' ORDER BY u.created_ms LIMIT 1`).Scan(&ownerID, &ownerLogin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("servernode: the backup has no owner")
		}
		return nil, err
	}
	if err := db.QueryRowContext(ctx, `SELECT name FROM networks`).Scan(&networkName); err != nil {
		return nil, err
	}
	value, err := server.NewToken(rand.Reader)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(value))
	now := time.Now()
	tokID, err := ids.New(ids.Token, now)
	if err != nil {
		return nil, err
	}
	expires := now.Add(server.DefaultInvitationLifetime)
	inv := &raftv1.CreateToken{Id: tokID, Hash: hash[:], Kind: "user", UserId: ownerID, ApprovalMode: "auto",
		MaxUses: 1, ExpiresMs: expires.UnixMilli()}
	// The root signs the manifest and the NodeCert of the new node key in one batch (ADR-0044).
	keys, err := signer.NewLocal(signer.Plain(filepath.Join(o.Dir, "keys")), now)
	if err != nil {
		return nil, err
	}
	ca, err := keys.CurrentCA()
	if err != nil {
		return nil, err
	}
	ncBody, err := joindesc.NodeCertBody(req.GetNodeId(), ed25519.PublicKey(req.GetApiPubkey()), b.GetNetworkFingerprint(),
		ca.Certificate().NotAfter())
	if err != nil {
		return nil, err
	}
	signed, err := sign.SignBodies(o.Root, []sign.Purpose{sign.PurposeManifest, sign.PurposeNodeCert}, [][]byte{body, ncBody})
	if err != nil {
		return nil, err
	}
	nc, err := proto.Marshal(signed[1])
	if err != nil {
		return nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(o.Dir, "keys", "node-cert.pb"), nc, 0o640); err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.RecoverCluster{Manifest: signed[0], JoinRequest: sreq, OwnerInvitation: inv})
	if err != nil {
		return nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(o.Dir, restoreFile), entry, 0o640); err != nil {
		return nil, err
	}
	// The owner invitation as a join text.
	sd, err := joindesc.Make(joindesc.Params{NetworkName: networkName, Fingerprint: b.GetNetworkFingerprint(),
		Endpoints: o.APIEndpoints, Pins: [][]byte{req.GetTlsSpkiHash()}, Token: value, Expires: expires,
		IssuerNodeID: req.GetNodeId()}, keys.Node(), signed[1])
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	joinFile := filepath.Join(o.Dir, "owner.mgjoin")
	if err := generation.WriteFileAtomic(joinFile, []byte(text+"\n"), 0o600); err != nil {
		return nil, err
	}
	// node.json last: its presence means a complete node.
	var cfg NodeConfig
	pending, err := os.ReadFile(filepath.Join(o.Dir, "node-pending.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(pending, &cfg); err != nil {
		return nil, err
	}
	cfg.NetworkID, cfg.Fingerprint = cur.GetNetworkId(), hex.EncodeToString(b.GetNetworkFingerprint())
	nb, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(o.Dir, "node.json"), nb, 0o640); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(o.Dir, "node-pending.json"))
	return &RestoreResult{JoinText: strings.TrimSpace(text), JoinFile: joinFile, OwnerLogin: ownerLogin,
		LastIndex: b.GetLastIndex()}, nil
}

// applyRestore sends the restore entry once, when this node is the leader.
func (rt *runtime) applyRestore(ctx context.Context) {
	file := filepath.Join(rt.dir, restoreFile)
	raw, err := os.ReadFile(file)
	if err != nil || !rt.raft.IsLeader() {
		return
	}
	p := &raftv1.RecoverCluster{}
	if err := proto.Unmarshal(raw, p); err != nil {
		rt.log.Error("restore entry", "error", err)
		return
	}
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := rt.srv.ApplyRestore(actx, p); err != nil {
		rt.log.Error("restore entry", "error", err)
		if !strings.Contains(err.Error(), "rejected") {
			return // again at the next step
		}
	}
	_ = os.Remove(file)
}

// BackupRoot returns the offline root of the network of a backup (the newest manifest of its checkpoint), for the
// detached signer of a restore.
func BackupRoot(ctx context.Context, data []byte, identities []age.Identity, tmpDir string) (ed25519.PublicKey, error) {
	b, _, err := backup.Open(data, identities...)
	if err != nil {
		return nil, err
	}
	chain, err := backup.Verify(ctx, b, tmpDir)
	if err != nil {
		return nil, err
	}
	r := chain.Current().GetRootPubkey()
	if len(r) != ed25519.PublicKeySize {
		return nil, errors.New("servernode: the network of the backup has no offline root: no restore (ADR-0046)")
	}
	return ed25519.PublicKey(r), nil
}

// BackupSummary describes a backup file for the confirmation of a restore (plan 44 §3.7): the network, the time, the
// revision (format 2) and the node, so that nobody restores an old backup by mistake.
func BackupSummary(data []byte, identities []age.Identity) (string, error) {
	b, h, err := backup.Open(data, identities...)
	if err != nil {
		return "", err
	}
	made := time.UnixMilli(b.GetCreatedMs()).UTC().Format(time.RFC3339)
	if h == nil {
		return fmt.Sprintf("network fingerprint %x, made %s by node %s, the entries up to %d (format 1: no revision)",
			b.GetNetworkFingerprint(), made, b.GetNodeId(), b.GetLastIndex()), nil
	}
	return fmt.Sprintf("network %s (fingerprint %x), made %s by node %s (%s), revision %d, the entries up to %d", h.Network,
		b.GetNetworkFingerprint(), made, h.NodeName, b.GetNodeId(), h.GetRevision(), b.GetLastIndex()), nil
}

package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

func nodeNamed(t *testing.T, c *Client, name string) *apiv1.ServerNode {
	t.Helper()
	nodes, err := c.Nodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes.GetNodes() {
		if n.GetName() == name {
			return n
		}
	}
	t.Fatalf("no node %s", name)
	return nil
}

// waitKeys waits until the node name has new keys in the manifest and no request, and its directory the old key
// and no next key: the node writes node-old.key first, and the rename of node-next.key to node.key ends the switch
// (signer.SyncKeys; the check found node-old.key before the rename under load).
func waitKeys(t *testing.T, c *Client, name, dir string) {
	t.Helper()
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		n := nodeNamed(t, c, name)
		_, errOld := os.Stat(filepath.Join(dir, "keys", "node-old.key"))
		_, errNext := os.Stat(filepath.Join(dir, "keys", "node-next.key"))
		if errOld == nil && errors.Is(errNext, os.ErrNotExist) && !n.GetKeysRequested() {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("the node %s has no new keys", name)
}

// TestRotateKeysVoters (F11c of plan 30, ADR-0048): without an offline root, the other voter signs the new keys;
// the node starts again with them, and the cluster accepts changes.
func TestRotateKeysVoters(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	dir, _ := startNode(t, first, "n2", "voter", nil)
	before := nodeNamed(t, alice, "n2")
	oldKey, _ := os.ReadFile(filepath.Join(dir, "keys", "node.key"))
	if _, signed, err := alice.RotateKeys(ctx, "n2", nil); err != nil || signed {
		t.Fatalf("request: %v %v", signed, err)
	}
	waitKeys(t, alice, "n2", dir)
	newKey, _ := os.ReadFile(filepath.Join(dir, "keys", "node.key"))
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("keys/node.key did not change")
	}
	after := nodeNamed(t, alice, "n2")
	if after.GetKeysSinceMs() <= before.GetKeysSinceMs() {
		t.Errorf("keys since %d, before %d", after.GetKeysSinceMs(), before.GetKeysSinceMs())
	}
	// The cluster still works with the new keys of n2 (both voters: n2 must be reachable for a majority).
	deadline := time.Now().Add(90 * time.Second)
	for {
		gid, _ := alice.NewID(ids.Group)
		_, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "after-rotation"}))
		// "in use": an earlier attempt was applied, but its answer did not come in time (a loaded host).
		if err == nil || strings.Contains(err.Error(), `group name "after-rotation" is in use`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a change after the rotation: %v", err)
		}
		time.Sleep(time.Second)
	}
	// A node that starts again joins Raft as before; the leader promotes a voter when it is reachable.
	for deadline := time.Now().Add(60 * time.Second); nodeNamed(t, alice, "n2").GetRaft() != "voter"; {
		if time.Now().After(deadline) {
			t.Fatalf("n2 in Raft: %s", nodeNamed(t, alice, "n2").GetRaft())
		}
		time.Sleep(time.Second)
	}
}

// TestRotateKeysRoot: with an offline root, the proposed keys wait; rotate-keys with the root signs them; the node
// starts again, and the client with the old pin still connects (the overlap of the TLS chain).
func TestRotateKeysRoot(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNode(t, sign.NewEd25519Signer(root))
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if _, _, err := alice.RotateKeys(ctx, "n1", nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for nodeNamed(t, alice, "n1").GetProposedKeys() == nil {
		if time.Now().After(deadline) {
			t.Fatal("no proposed keys")
		}
		time.Sleep(300 * time.Millisecond)
	}
	if _, _, err := alice.RotateKeys(ctx, "n1", nil); err == nil {
		t.Fatal("signed without the root")
	}
	if _, signed, err := alice.RotateKeys(ctx, "n1", rootSigner(root)); err != nil || !signed {
		t.Fatalf("signature of the root: %v %v", signed, err)
	}
	// The node starts again with its new keys; the sessions of its old key end: log in again.
	deadline = time.Now().Add(90 * time.Second)
	for {
		_, err := alice.Nodes(ctx)
		if err == nil {
			break
		}
		alice.Session = nil
		if err := alice.Login(ctx, "alice", "a long password for alice", freshCode(t, alice), ""); err != nil &&
			time.Now().After(deadline) {
			t.Fatalf("login after the rotation: %v", err)
		}
		time.Sleep(time.Second)
	}
	waitKeys(t, alice, "n1", first.dir)
	if _, err := os.Stat(filepath.Join(first.dir, "keys", "node-cert.pb")); err != nil {
		t.Errorf("no NodeCert of the new key: %v", err)
	}
}

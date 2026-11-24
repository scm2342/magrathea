package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestAddServerNode (plans/23, step 0.6c): a second server node joins a network with an offline root: it makes its
// keys and request, the owner adds it with the root key, the node gets the manifest chain and the state, and the
// leader makes it a voter.
func TestAddServerNode(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNode(t, sign.NewEd25519Signer(root))
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := t.TempDir()
	text, err := servernode.PrepareJoin(servernode.PrepareOptions{Dir: dir, Name: "n2", NebulaEndpoints: []string{"192.0.2.2:4242"},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIPort: uint16(p), APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	// Join before the node is in the manifest: refused.
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err == nil {
		t.Fatal("join before admin node add")
	}
	if _, err := alice.AddNode(ctx, text, "voter", nil); err == nil {
		t.Fatal("add without the root key in a network with a root")
	}
	if _, err := alice.AddNode(ctx, text, "voter", root); err != nil {
		t.Fatalf("add node: %v", err)
	}
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err != nil {
		t.Fatalf("join: %v", err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- servernode.RunWith(rctx, dir, servernode.RunOptions{Logger: quiet}) }()
	t.Cleanup(func() { cancel(); <-done })

	// The leader adds n2 as a non-voter, then promotes it.
	deadline := time.Now().Add(90 * time.Second)
	for {
		nodes, err := alice.Nodes(ctx)
		if err == nil && len(nodes.GetNodes()) == 2 && nodes.GetManifestVersion() == 2 && nodes.GetOfflineRoot() {
			if nodes.GetFingerprint() != first.fingerprint {
				t.Fatalf("fingerprint %q, want %q", nodes.GetFingerprint(), first.fingerprint)
			}
			// Both nodes report their version (the feature gate, question 97).
			var n2 string
			reported := 0
			for _, n := range nodes.GetNodes() {
				if n.GetName() == "n2" {
					n2 = n.GetRaft()
				}
				if n.GetVersion() != "" {
					reported++
				}
			}
			if n2 == "voter" && reported == 2 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("n2 is not a voter, or a version is not reported: %v %v", nodes, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	// n2 has the replicated state.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var users int
	if err := db.QueryRow(`SELECT count(*) FROM users`).Scan(&users); err != nil || users != 1 {
		t.Errorf("users on n2: %d %v", users, err)
	}
	// n2 is a voter, thus a credential node: n1 shares the credential key with it (step 0.6d5).
	want, err := os.ReadFile(filepath.Join(first.dir, "keys", "credential.key"))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		got, err := os.ReadFile(filepath.Join(dir, "keys", "credential.key"))
		if err == nil && bytes.Equal(got, want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("n2 has not the credential key of n1: %v", err)
		}
	}
	// A change through the leader reaches n2.
	gid, _ := alice.NewID(ids.Group)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "after-join"})); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var groups int
		if db.QueryRow(`SELECT count(*) FROM groups WHERE name = 'after-join'`).Scan(&groups) == nil && groups == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the change did not reach n2")
		}
	}

	// Demote, promote and remove n2 (step 0.6d3): the leader follows the state in Raft.
	waitRaft := func(want string) {
		t.Helper()
		var nodes any
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			resp, err := alice.Nodes(ctx)
			if err != nil {
				nodes = err
				continue
			}
			nodes = resp
			got := "gone"
			for _, n := range resp.GetNodes() {
				if n.GetName() == "n2" {
					got = n.GetRaft()
				}
			}
			if got == want {
				return
			}
		}
		t.Fatalf("n2 is not %s in Raft: %v", want, nodes)
	}
	if _, err := alice.SetNodeRole(ctx, "n2", "nonvoter", root); err != nil {
		t.Fatalf("demote: %v", err)
	}
	waitRaft("nonvoter")
	if _, err := alice.SetNodeRole(ctx, "n1", "nonvoter", root); err == nil {
		t.Fatal("the last voter was demoted")
	}
	if _, err := alice.SetNodeRole(ctx, "n2", "voter", root); err != nil {
		t.Fatalf("promote: %v", err)
	}
	waitRaft("voter")
	if _, err := alice.RemoveNode(ctx, "n2", root); err != nil {
		t.Fatalf("remove: %v", err)
	}
	waitRaft("gone")
}

// TestAddServerNodeWithoutRoot (plans/23): without an offline root, the client sends the manifest without a
// signature; the change set waits as approved until the voter (the first node) signs it, then it is applied.
func TestAddServerNodeWithoutRoot(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	dir := t.TempDir()
	text, err := servernode.PrepareJoin(servernode.PrepareOptions{Dir: dir, Name: "n2", NebulaEndpoints: []string{"192.0.2.2:4242"},
		NodeConfig: servernode.NodeConfig{Listen: "127.0.0.1:1", APIPort: 1, APIEndpoints: []string{"https://127.0.0.1:1"},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	rev, err := alice.AddNode(ctx, text, "nonvoter", nil)
	if err != nil || rev == 0 {
		t.Fatalf("add node: revision %d, %v", rev, err)
	}
	nodes, err := alice.Nodes(ctx)
	if err != nil || len(nodes.GetNodes()) != 2 || nodes.GetManifestVersion() != 2 || nodes.GetOfflineRoot() {
		t.Fatalf("nodes: %v %v", nodes, err)
	}
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err != nil {
		t.Fatalf("join: %v", err)
	}
}

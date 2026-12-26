package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/sha256"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/crypto/curve25519"
)

// TestAddServerNode (plans/23, step 0.6c): a second server node joins a network with an offline root: it makes its
// keys and request, the owner adds it with the root key, the node gets the manifest chain and the state, and the
// leader makes it a voter.
//
// ADR-0100: both nodes run with the wrapping keys. The credential key from the share, the new credential key of the
// rotation and its removal on n2 use only encrypted files: no plain key file of the server process is written.
func TestAddServerNode(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	w1, w2 := testWrapKeys(), testWrapKeys()
	first := ownerNodeOpts(t, sign.NewEd25519Signer(root), func(o *servernode.RunOptions) { o.WrapKeys = w1 })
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
	if _, err := alice.AddNode(ctx, text, "voter", rootSigner(root)); err != nil {
		t.Fatalf("add node: %v", err)
	}
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err != nil {
		t.Fatalf("join: %v", err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- servernode.RunWith(rctx, dir, servernode.RunOptions{Logger: quiet, WrapKeys: w2}) }()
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
	want, err := sealedKey(first.dir, w1, "credential.key")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		got, err := sealedKey(dir, w2, "credential.key")
		if err == nil && bytes.Equal(got, want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("n2 has not the credential key of n1: %v", err)
		}
	}
	// n2 loses the setting (step 0.6d6): n1 makes a new credential key, n2 forgets the old one, and each record
	// opens with the new key of n1.
	if _, err := alice.SetNodeCredentials(ctx, "n2", false, rootSigner(root)); err != nil {
		t.Fatalf("credentials off: %v", err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		got, err := sealedKey(first.dir, w1, "credential.key")
		_, gone := os.Stat(filepath.Join(dir, "keys", "credential.key.enc"))
		if err == nil && !bytes.Equal(got, want) && os.IsNotExist(gone) {
			checkRecords(t, first.dir, got)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no new credential key on n1, or n2 has a key: %v %v", err, gone)
		}
	}
	// ADR-0100: no plain key file of the server process on either node.
	for _, d := range []string{first.dir, dir} {
		if left, err := servernode.PlainKeyFiles(d); err != nil || len(left) > 0 {
			t.Errorf("plain key files in %s: %v %v", d, left, err)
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
	if _, err := alice.SetNodeRole(ctx, "n2", "nonvoter", rootSigner(root)); err != nil {
		t.Fatalf("demote: %v", err)
	}
	waitRaft("nonvoter")
	if _, err := alice.SetNodeRole(ctx, "n1", "nonvoter", rootSigner(root)); err == nil {
		t.Fatal("the last voter was demoted")
	}
	if _, err := alice.SetNodeRole(ctx, "n2", "voter", rootSigner(root)); err != nil {
		t.Fatalf("promote: %v", err)
	}
	waitRaft("voter")
	if _, err := alice.RemoveNode(ctx, "n2", rootSigner(root)); err != nil {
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

// checkRecords opens each credential record of the state of the node in dir with the credential key keyPEM.
func checkRecords(t *testing.T, dir string, keyPEM []byte) {
	t.Helper()
	blk, _ := pem.Decode(keyPEM)
	var priv, pub [32]byte
	copy(priv[:], blk.Bytes)
	p, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(pub[:], p)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id, user_id, data FROM credentials`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, user string
		var data []byte
		if err := rows.Scan(&id, &user, &data); err != nil {
			t.Fatal(err)
		}
		if _, err := credential.Open(&pub, &priv, data, user, id); err != nil {
			t.Errorf("record %s does not open with the new key: %v", id, err)
		}
		n++
	}
	if n == 0 {
		t.Error("no credential records")
	}
}

// startNode prepares, adds, joins and runs a second server node with the role. It returns its directory and a
// function that stops it.
func startNode(t *testing.T, first *firstNode, name, role string, root ed25519.PrivateKey) (string, func()) {
	t.Helper()
	return startNodeWith(t, first, name, role, root, nil)
}

// startNodeWith is startNode with an edit of the run options of the new node.
func startNodeWith(t *testing.T, first *firstNode, name, role string, root ed25519.PrivateKey,
	edit func(*servernode.RunOptions)) (string, func()) {
	t.Helper()
	needServerNode(t)
	ctx := context.Background()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := t.TempDir()
	text, err := servernode.PrepareJoin(servernode.PrepareOptions{Dir: dir, Name: name, NebulaEndpoints: []string{"192.0.2.9:4242"},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIPort: uint16(p), APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.c.AddNode(ctx, text, role, rootSigner(root)); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err != nil {
		t.Fatalf("join %s: %v", name, err)
	}
	return dir, runNodeWith(t, dir, edit)
}

// runNode runs the server node of dir until the returned function (or the end of the test) stops it.
func runNode(t *testing.T, dir string) func() { return runNodeWith(t, dir, nil) }

// runNodeWith is runNode with an edit of the run options.
func runNodeWith(t *testing.T, dir string, edit func(*servernode.RunOptions)) func() {
	needServerNode(t)
	rctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	o := servernode.RunOptions{Logger: quiet}
	if edit != nil {
		edit(&o)
	}
	go func() {
		err := servernode.RunWith(rctx, dir, o)
		if err != nil && rctx.Err() == nil {
			t.Logf("node %s stopped: %v", dir, err)
		}
		done <- err
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

// TestVoterRecommendation (questions 96 and 98): with the automatic voter management, the leader recommends the
// promotion of a reachable non-voter when the cluster has fewer voters than the target; an admin applies it.
func TestVoterRecommendation(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	_, _ = startNode(t, first, "n2", "nonvoter", nil)
	nodes, err := alice.Nodes(ctx)
	// S-18: one voter; plan 57 step i: the node of the test keeps its keys in plain files (no signer process).
	if err != nil || nodes.GetVoterManagement() != "manual" || nodes.GetVoterTarget() != 3 || len(nodes.GetWarnings()) != 3 ||
		nodes.GetWarnings()[1] != server.OneVoterWarning || !strings.Contains(nodes.GetWarnings()[2], "plain files") {
		t.Fatalf("manual: %v %v", nodes, err)
	}
	// The certificates of the real issue (owner device, node) are not anomalies (question 99).
	if a := nodes.GetIssueAnomalies(); len(a) != 0 {
		t.Errorf("anomalies of correct certificates: %q", a)
	}
	if _, err := alice.SetVoterSettings(ctx, "automatic", 0); err != nil {
		t.Fatalf("settings: %v", err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		nodes, err = alice.Nodes(ctx)
		if err == nil && nodes.GetRecommendation().GetPromote() == "n2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recommendation: %v %v", nodes, err)
		}
	}
	if _, err := alice.ApplyRecommendation(ctx, nil); err != nil {
		t.Fatalf("apply: %v", err)
	}
	nodes, err = alice.Nodes(ctx)
	if err != nil || nodes.GetRecommendation() != nil {
		t.Fatalf("after apply: %v %v", nodes, err)
	}
	for _, n := range nodes.GetNodes() {
		if n.GetName() == "n2" && n.GetRole() != "voter" {
			t.Fatalf("n2 is %s", n.GetRole())
		}
	}
	// 2 voters: the warning of question 96.
	if w := nodes.GetWarnings(); len(w) == 0 || !strings.Contains(w[0], "2 voters") {
		t.Errorf("warnings %q", w)
	}
}

// TestRevokeDeviceLocal (plans/07): without quorum, an admin revokes a device on the node that answers; the node
// stores the signed statement and sends it to the cluster when quorum returns.
func TestRevokeDeviceLocal(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	invite(t, alice, "bob")
	dir2, stop := startNode(t, first, "n2", "voter", nil)
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		nodes, err := alice.Nodes(ctx)
		if err == nil && len(nodes.GetNodes()) == 2 && nodes.GetNodes()[1].GetRaft() == "voter" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("n2 is not a voter: %v %v", nodes, err)
		}
	}
	stop() // 2 voters, one down: no quorum

	committed, err := alice.RevokeDeviceLocal(ctx, "bob-pc")
	if err != nil || committed {
		t.Fatalf("local revocation without quorum: committed %v, %v", committed, err)
	}
	local, err := sql.Open("sqlite", "file:"+filepath.Join(first.dir, "local.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	var open int
	if err := local.QueryRow(`SELECT count(*) FROM local_revocations WHERE committed_ms IS NULL`).Scan(&open); err != nil || open != 1 {
		t.Fatalf("local revocations: %d %v", open, err)
	}
	// Quorum again: the replay revokes the device in the cluster.
	runNode(t, dir2)
	state, err := sql.Open("sqlite", "file:"+filepath.Join(first.dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	for deadline := time.Now().Add(120 * time.Second); ; time.Sleep(time.Second) {
		var st string
		if state.QueryRow(`SELECT state FROM devices WHERE name = 'bob-pc'`).Scan(&st) == nil && st == "revoked" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the cluster did not get the local revocation")
		}
	}
}

// TestRecoverCluster (plans/08 G8): both voters are lost; n1 recovers from its replica with the offline root, is
// the only voter, accepts changes; n2 rejoins as a non-voter.
func TestRecoverCluster(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNode(t, sign.NewEd25519Signer(root))
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	dir2, stop2 := startNode(t, first, "n2", "voter", root)
	waitNodes := func(what string, ok func(*apiv1.ListNodesResponse) bool) {
		t.Helper()
		var last any
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			nodes, err := alice.Nodes(ctx)
			if err == nil && ok(nodes) {
				return
			}
			last = fmt.Sprint(nodes, err)
		}
		t.Fatalf("%s: %v", what, last)
	}
	role := func(nodes *apiv1.ListNodesResponse, name string) (string, string) {
		for _, n := range nodes.GetNodes() {
			if n.GetName() == name {
				return n.GetRole(), n.GetRaft()
			}
		}
		return "", ""
	}
	waitNodes("n2 a voter", func(r *apiv1.ListNodesResponse) bool { _, raft := role(r, "n2"); return raft == "voter" })
	version := uint64(0)
	if r, err := alice.Nodes(ctx); err == nil {
		version = r.GetManifestVersion()
	}
	stop2()
	first.stop()

	if err := servernode.Recover(ctx, first.dir, nil); err == nil {
		t.Fatal("recovery without the root key of a network with a root")
	}
	// The root signs before the recovery changes anything (the detached flow can fail or stop, ADR-0044).
	if err := servernode.Recover(ctx, first.dir, failingSigner{sign.NewEd25519Signer(root)}); err == nil {
		t.Fatal("recovery with a failed signature of the root")
	}
	if _, err := os.Stat(filepath.Join(first.dir, "recover-manifest.pb")); err == nil {
		t.Fatal("a recovery manifest after a failed signature")
	}
	if pub, err := servernode.NetworkRoot(ctx, first.dir); err != nil || !pub.Equal(root.Public()) {
		t.Fatalf("network root %x %v", pub, err)
	}
	if err := servernode.Recover(ctx, first.dir, sign.NewEd25519Signer(root)); err != nil {
		t.Fatalf("recover: %v", err)
	}
	runNode(t, first.dir)
	waitNodes("n1 alone after the recovery", func(r *apiv1.ListNodesResponse) bool {
		r2, _ := role(r, "n2")
		_, raft1 := role(r, "n1")
		return r.GetManifestVersion() == version+1 && r2 == "nonvoter" && raft1 == "voter"
	})
	gid, _ := alice.NewID(ids.Group)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "after-recovery"})); err != nil {
		t.Fatalf("change after the recovery: %v", err)
	}
	// n2 joins the recovered cluster.
	if err := servernode.Rejoin(ctx, dir2, "https://"+first.addr); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	runNode(t, dir2)
	waitNodes("n2 in the recovered cluster", func(r *apiv1.ListNodesResponse) bool { _, raft := role(r, "n2"); return raft == "nonvoter" })
}

// TestConfigAgreement (ADR-0043): the switch of the agreement goes into the next manifest; the voter signs it.
func TestConfigAgreement(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if _, err := alice.SetConfigAgreement(ctx, true, nil); err == nil || !strings.Contains(err.Error(), "on already") {
		t.Fatalf("on when it is on: %v", err)
	}
	// The web GUI shows the switches of the current manifest.
	if agree, ent, err := alice.ManifestSwitches(ctx); err != nil || !agree || !ent {
		t.Fatalf("the switches of a new network: agreement %v, entitlements %v, %v", agree, ent, err)
	}
	if rev, err := alice.SetConfigAgreement(ctx, false, nil); err != nil || rev == 0 {
		t.Fatalf("off: revision %d, %v", rev, err)
	}
	nodes, err := alice.Nodes(ctx)
	if err != nil || nodes.GetManifestVersion() != 2 {
		t.Fatalf("nodes: %v %v", nodes, err)
	}
	if agree, _, err := alice.ManifestSwitches(ctx); err != nil || agree {
		t.Fatalf("the agreement after off: %v, %v", agree, err)
	}
	if _, err := alice.SetConfigAgreement(ctx, false, nil); err == nil || !strings.Contains(err.Error(), "off already") {
		t.Fatalf("off when it is off: %v", err)
	}
	if _, err := alice.SetConfigAgreement(ctx, true, nil); err != nil {
		t.Fatalf("on: %v", err)
	}
}

// failingSigner is a root that does not sign (a detached signature that the admin stopped).
type failingSigner struct{ sign.Signer }

func (failingSigner) Sign([]byte) ([]byte, error) { return nil, errors.New("not signed") }

// rootSigner is the signer of the root key k (nil: none).
func rootSigner(k ed25519.PrivateKey) sign.Signer {
	if k == nil {
		return nil
	}
	return sign.NewEd25519Signer(k)
}

// TestSetRoot (ADR-0044, F10): the rotation of the offline root; afterwards, only the new root signs a manifest.
func TestSetRoot(t *testing.T) {
	_, old, _ := ed25519.GenerateKey(rand.Reader)
	newPub, nw, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNode(t, sign.NewEd25519Signer(old))
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if _, err := alice.SetRoot(ctx, newPub, rootSigner(old), nil); err == nil {
		t.Fatal("a rotation without the signature of the new root")
	}
	if _, err := alice.SetRoot(ctx, newPub, nil, rootSigner(nw)); err == nil {
		t.Fatal("a rotation without the signature of the old root")
	}
	if _, err := alice.SetRoot(ctx, newPub, rootSigner(old), rootSigner(nw)); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if pub, err := alice.NetworkRoot(ctx); err != nil || !pub.Equal(newPub) {
		t.Fatalf("network root %x %v", pub, err)
	}
	if _, err := alice.SetConfigAgreement(ctx, false, rootSigner(old)); err == nil {
		t.Error("the old root signs after the rotation")
	}
	if _, err := alice.SetConfigAgreement(ctx, false, rootSigner(nw)); err != nil {
		t.Errorf("the new root: %v", err)
	}
}

// TestNodeEndpoints (plan 31, question 172): new endpoints of a server node: the next manifest has them (the voter
// signs), node list shows them, and a new join descriptor has the new API endpoint.
func TestNodeEndpoints(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	nodes, err := alice.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := nodes.GetNodes()[0].GetId()
	if _, err := alice.SetNodeEndpoints(ctx, id, []string{"198.51.100.7:4242"}, []string{"https://198.51.100.7:4242"},
		7*24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if nodes, err = alice.Nodes(ctx); err != nil || nodes.GetManifestVersion() != 2 ||
		strings.Join(nodes.GetNodes()[0].GetApiEndpoints(), " ") != "https://198.51.100.7:4242" {
		t.Fatalf("nodes: %v %v", nodes, err)
	}
	value, _ := joindesc.NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	tokID, _ := alice.NewID(ids.Token)
	user, err := alice.UserID(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateToken{Id: tokID, Hash: h[:], Kind: "user", UserId: user,
		ApprovalMode: "approval", MaxUses: 1, ExpiresMs: time.Now().Add(time.Hour).UnixMilli(),
		ProofPubkey: joindesc.TokenProofKey(value).Public().Key})); err != nil {
		t.Fatal(err)
	}
	text, err := alice.JoinDescriptor(ctx, value)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(d.GetEndpoints(), " ") != "https://198.51.100.7:4242" {
		t.Errorf("join descriptor endpoints %v", d.GetEndpoints())
	}
}

// testWrapKeys returns new wrapping keys of a server process (ADR-0100).
func testWrapKeys() *servernode.WrapKeys {
	w := &servernode.WrapKeys{Server: make([]byte, 32), Nebula: make([]byte, 32), Protection: "credential"}
	_, _ = rand.Read(w.Server)
	_, _ = rand.Read(w.Nebula)
	return w
}

// sealedKey decrypts the key file name of the server process of the data directory dir with the wrapping key
// server-key of w.
func sealedKey(dir string, w *servernode.WrapKeys, name string) ([]byte, error) {
	ks, err := keystore.New(filepath.Join(dir, "keys"), w.Server)
	if err != nil {
		return nil, err
	}
	return ks.Read(name + ".enc")
}

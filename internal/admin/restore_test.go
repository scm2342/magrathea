package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/store"
)

// TestRestore (ADR-0046, ADR-0050): the backup of a lost network becomes a new node with the state; the root signs
// it; the node sends the restore entry; the owner gets a new invitation, and the credentials go.
func TestRestore(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNodeOpts(t, sign.NewEd25519Signer(root), func(o *servernode.RunOptions) { o.CheckpointEvery = 8 })
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	if _, err := alice.SetBackupRecipients(ctx, []string{id.Recipient().String()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		gid, _ := alice.NewID(ids.Group)
		if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "g" + strconv.Itoa(i)})); err != nil {
			t.Fatal(err)
		}
	}
	r, err := alice.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first.stop() // the loss of the network

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := t.TempDir()
	other, _, _ := sign.GenerateEd25519()
	o := servernode.RestoreOptions{Dir: dir, Backup: r.GetBackup(), Identities: []age.Identity{id}, Root: other,
		Name: "n9", NebulaEndpoints: []string{"192.0.2.9:4242"},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIPort: uint16(p), APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}}
	if _, err := servernode.RestoreBackup(ctx, o); err == nil {
		t.Fatal("a restore with another root")
	}
	dir = t.TempDir()
	o.Dir, o.Root, o.NebulaSocket = dir, sign.NewEd25519Signer(root), filepath.Join(dir, "neb.sock")
	res, err := servernode.RestoreBackup(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if res.OwnerLogin != "alice" || res.JoinText == "" {
		t.Fatalf("result %+v", res)
	}
	if _, err := joindesc.Parse(res.JoinText); err != nil {
		t.Errorf("owner invitation: %v", err)
	}
	stop := runNode(t, dir)
	defer stop()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "recover-restore.pb")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the restore entry was not applied")
		}
		time.Sleep(200 * time.Millisecond)
	}
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var voters, groups, creds int
	var state string
	_ = db.QueryRow(`SELECT count(*) FROM nodes WHERE role = 'voter' AND name = 'n9'`).Scan(&voters)
	_ = db.QueryRow(`SELECT count(*) FROM groups WHERE name LIKE 'g%'`).Scan(&groups)
	_ = db.QueryRow(`SELECT count(*) FROM credentials`).Scan(&creds)
	_ = db.QueryRow(`SELECT state FROM users WHERE login = 'alice'`).Scan(&state)
	if voters != 1 || groups != 10 || creds != 0 || state != "invited" {
		t.Errorf("after the restore: voters %d, groups %d, credentials %d, alice %s", voters, groups, creds, state)
	}
}

// TestBackupOfNewNetwork (ADR-0046): a new network has no checkpoint yet (the first one comes at entry 1024); the
// backup asks for one (the node command Checkpoint) and then works, and the backup restores.
func TestBackupOfNewNetwork(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNodeOpts(t, sign.NewEd25519Signer(root), nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	if _, err := alice.SetBackupRecipients(ctx, []string{id.Recipient().String()}); err != nil {
		t.Fatal(err)
	}
	r, err := alice.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.GetCheckpointIndex() == 0 || r.GetCheckpointIndex() > r.GetLastIndex() {
		t.Errorf("checkpoint %d, last %d", r.GetCheckpointIndex(), r.GetLastIndex())
	}
	// A second backup at once: the same checkpoint (no new one for each backup).
	r2, err := alice.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r2.GetCheckpointIndex() != r.GetCheckpointIndex() {
		t.Errorf("a new checkpoint for the second backup: %d, %d", r2.GetCheckpointIndex(), r.GetCheckpointIndex())
	}
	first.stop()
	// The new node has the name of the lost node (the usual case): the lost node becomes n1-lost.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := t.TempDir()
	o := servernode.RestoreOptions{Dir: dir, Backup: r.GetBackup(), Identities: []age.Identity{id},
		Root: sign.NewEd25519Signer(root), Name: "n1", NebulaEndpoints: []string{"192.0.2.1:4242"},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIPort: uint16(p), APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}}
	if _, err := servernode.RestoreBackup(ctx, o); err != nil {
		t.Fatal(err)
	}
	stop := runNode(t, dir)
	defer stop()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "recover-restore.pb")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the restore entry was not applied")
		}
		time.Sleep(200 * time.Millisecond)
	}
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var voter, lost string
	_ = db.QueryRow(`SELECT role FROM nodes WHERE name = 'n1'`).Scan(&voter)
	_ = db.QueryRow(`SELECT role FROM nodes WHERE name = 'n1-lost'`).Scan(&lost)
	var rejected int
	_ = db.QueryRow(`SELECT count(*) FROM command_rejections`).Scan(&rejected)
	if voter != "voter" || lost != "nonvoter" {
		t.Errorf("after the restore: n1 %q, n1-lost %q (%d rejections)", voter, lost, rejected)
	}
}

package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestRotateCA (F11 of plan 30, ADR-0047): with an offline root, the new CA of a node waits; node list shows it,
// and the root signs it (node rotate-ca).
func TestRotateCA(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	first := ownerNodeOpts(t, sign.NewEd25519Signer(root), func(o *servernode.RunOptions) {
		o.CARotateBefore = 3 * 365 * 24 * time.Hour // the CA of 2 years ends "soon": the node proposes at once
	})
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	var waiting bool
	for i := 0; i < 100 && !waiting; i++ {
		nodes, err := alice.Nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		waiting = len(nodes.GetNodes()[0].GetProposedCa()) > 0
		if waiting && !strings.Contains(strings.Join(nodes.GetWarnings(), "\n"), "magrathea admin node rotate-ca n1") {
			t.Errorf("warnings %v", nodes.GetWarnings())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("no new CA waits for the root")
	}
	if _, err := alice.RotateCA(ctx, "n1", nil); err == nil {
		t.Fatal("signed without the root")
	}
	if _, err := alice.RotateCA(ctx, "n1", rootSigner(root)); err != nil {
		t.Fatal(err)
	}
	nodes, err := alice.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := nodes.GetNodes()[0]; n.GetNextCaNotAfterMs() <= n.GetCaNotAfterMs() || len(n.GetProposedCa()) > 0 {
		t.Fatalf("after the signature: CA %d, next %d, waiting %v", n.GetCaNotAfterMs(), n.GetNextCaNotAfterMs(),
			len(n.GetProposedCa()) > 0)
	}
	if _, err := alice.RotateCA(ctx, "n1", rootSigner(root)); err == nil {
		t.Error("a second signature without a new CA")
	}
}

// TestRotateCAVoters (ADR-0047): without an offline root, the other voter signs the new CA of a node
// automatically.
func TestRotateCAVoters(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	_, _ = startNodeWith(t, first, "n2", "voter", nil, func(o *servernode.RunOptions) {
		o.CARotateBefore = 3 * 365 * 24 * time.Hour
	})
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		nodes, err := alice.Nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes.GetNodes() {
			if n.GetName() == "n2" && n.GetNextCaNotAfterMs() > 0 && len(n.GetProposedCa()) == 0 {
				if len(nodes.GetNodes()) != 2 || nodes.GetNodes()[0].GetNextCaNotAfterMs() != 0 {
					t.Errorf("nodes %v", nodes.GetNodes())
				}
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the new CA of n2 is not in the manifest (the voter n1 did not sign it)")
}

package server

import (
	"context"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestBundleDocuments (plan 47 §4.3): after a PutDocument, the configuration bundle of each device of a user names the
// document that waits (without its text); the bundle of the node does not.
func TestBundleDocuments(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d := snap.bundles[laptop.id].GetDocuments(); len(d) != 0 {
		t.Fatalf("documents before the first one: %v", d)
	}
	id, _ := ids.New(ids.Document, time.Now())
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: &raftv1.PutDocument{
		DocumentId: id, Type: "terms", Title: "Terms", Text: "Rules.", Target: "network"}}}); res.Reason != "" {
		t.Fatal(res.Reason)
	}
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	d := snap.bundles[laptop.id].GetDocuments()
	if len(d) != 1 || d[0].GetDocumentId() != id || d[0].GetTitle() != "Terms" || len(d[0].GetHash()) != 32 {
		t.Fatalf("the documents of the laptop: %v", d)
	}
	if n := snap.bundles[e.net.NodeID].GetDocuments(); len(n) != 0 {
		t.Errorf("the documents of the node: %v", n)
	}
}

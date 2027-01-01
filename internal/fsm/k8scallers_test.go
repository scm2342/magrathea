package fsm

import (
	"context"
	"database/sql"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// countingQuerier counts the queries of a querier.
type countingQuerier struct {
	q querier
	n int
}

func (c *countingQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	c.n++
	return c.q.QueryContext(ctx, query, args...)
}

func (c *countingQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	c.n++
	return c.q.QueryRowContext(ctx, query, args...)
}

// TestK8sIdentityCallersQueries (S-530, SR-2026-12-25): the count of the callers of the permitted publications (the
// review of each change set) makes a constant number of queries, not one for each caller of each publication.
func TestK8sIdentityCallersQueries(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	k.Namespaces[0].Identity = []string{"gitlab*"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	for _, svc := range []string{"gitlab-a", "gitlab-b", "gitlab-c"} {
		n.enrolledProxy(op, k.Id, svc)
	}
	for _, u := range []string{"bob", "carol", "dave"} {
		n.addUserV2(u)
	}
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})))
	pubs, err := K8sIdentityPublications(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil || len(pubs) != 3 {
		t.Fatalf("the permitted publications %+v, %v", pubs, err)
	}
	s, err := compileState(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statemodel.LoadCallerKeys(ctx, n.db) // one query of the review for all kinds
	if err != nil {
		t.Fatal(err)
	}
	q := &countingQuerier{q: n.db}
	callers, _, err := k8sIdentityCallers(ctx, q, pubs, s, &identityModes{keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, c := range callers {
		total += c
	}
	if total < 3*4 {
		t.Fatalf("the callers %v: the test needs more", callers)
	}
	if q.n > 2 {
		t.Errorf("%d queries for %d callers of %d publications, want at most 2", q.n, total, len(pubs))
	}
}

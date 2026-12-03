package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestLeaseTime (S-69, SR-2026-12-03): a lease (the webhook sender, the OIDC refresher) with a time far after the
// seal of the node is refused, so that one compromised credential node can not keep a lease for years; a lease of a
// node that is not an active credential node (for example a removed node) is free.
func TestLeaseTime(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node := n.nodeID()
	future := n.now + 10*365*24*3600_000
	webhook := func(at, until int64) []byte {
		return n.nodeCommand(n.f.node, node, raftv1.CommandType_COMMAND_TYPE_WEBHOOK_STEP,
			&raftv1.WebhookStep{TimeMs: at, UntilMs: until})
	}
	refresher := func(at, until int64) []byte {
		return n.nodeCommand(n.f.node, node, raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE,
			&raftv1.TakeRefresherLease{TimeMs: at, UntilMs: until})
	}
	wantReject(t, n.apply(webhook(future, future+60_000)), "after the time of the seal")
	wantReject(t, n.apply(refresher(future, future+60_000)), "after the time of the seal")
	// A lease of a node that is not an active credential node is free (it stays in the state after a removal): a
	// removed node with a lease until the future.
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_gone', network_id, 'gone', 'nonvoter', '10.87.0.250', 'fd00::250', randomblob(32),
		randomblob(32), 1, 'removed', created_ms FROM nodes LIMIT 1`)
	n.exec(`INSERT OR REPLACE INTO webhook_lease SELECT id, 'nod_gone', ? FROM networks`, future)
	n.exec(`INSERT OR REPLACE INTO refresher_lease SELECT id, 'nod_gone', ? FROM networks`, future)
	mustApply(t, n.apply(webhook(n.now, n.now+60_000)))
	mustApply(t, n.apply(refresher(n.now, n.now+60_000)))
	if h, _, _ := WebhookHolder(ctx, n.db, n.f.payload.GetNetworkId()); h != node {
		t.Errorf("the webhook lease: %q", h)
	}
	if h, _, _ := RefresherHolder(ctx, n.db, n.f.payload.GetNetworkId()); h != node {
		t.Errorf("the refresher lease: %q", h)
	}
}

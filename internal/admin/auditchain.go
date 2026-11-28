package admin

import (
	"sort"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/auditchain"
)

// CheckAuditChain checks the hash chain of the events that a reader has (F22 of the security review): the hash of
// each event with a number and the links between neighbors. It returns the number of events in the chain and of
// the checked links.
func CheckAuditChain(events []*apiv1.AuditEvent) (chained, links int, err error) {
	var ls []auditchain.Linked
	for _, e := range events {
		if e.GetSeq() == 0 {
			continue // from before the chain
		}
		var details []byte
		if e.GetDetailsJson() != "" {
			details = []byte(e.GetDetailsJson())
		}
		var prev []byte
		if len(e.GetPrevHash()) > 0 {
			prev = e.GetPrevHash()
		}
		ls = append(ls, auditchain.Linked{Event: auditchain.Event{ID: e.GetId(), TimeMs: e.GetTimeMs(), NodeID: e.GetNodeId(),
			Actor: e.GetActor(), Action: e.GetAction(), Target: e.GetTarget(), Details: details}, Seq: e.GetSeq(),
			Prev: prev, Hash: e.GetHash()})
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Seq < ls[j].Seq })
	links, err = auditchain.Verify(ls)
	return len(ls), links, err
}
